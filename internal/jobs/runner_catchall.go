package jobs

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/forria64/sever/internal/catchall"
	"github.com/forria64/sever/internal/gate"
	"github.com/forria64/sever/internal/scope"
	"github.com/forria64/sever/internal/stagekit"
	"github.com/forria64/sever/internal/store"
)

// stageCatchall computes per-zone content baselines and demotes
// hall-of-mirror hosts to the catchall class, keeping one
// representative per zone fully crawlable so the wildcard app enters
// the normal inventory. Fail-soft: an error aborts the stage and the
// run continues; already-demoted hosts keep their store rows.
//
// The matcher gates everything the stage sends on the wire: a zone
// outside the run's scope is never baselined, so no synthesized probe
// name under an excluded wildcard branch is ever contacted, and
// out-of-scope hosts neither match nor represent a zone.
//
// Takeover invariant: this stage only rewrites gate_class and
// gate_signal on subdomain rows. stageTakeover builds its candidates
// from CNAME records alone and never reads the class, so takeover
// candidacy is structurally unaffected by demotion.
func (r *StageRunner) stageCatchall(
	ctx context.Context, db *store.DB, domain Domain, runID int64,
	progress Progress, decisions []gate.Decision, policy *gate.Policy, matcher scope.Matcher,
) ([]gate.Decision, error) {
	deps := r.Deps
	cfg := deps.Config.Catchall
	target := string(domain)

	apex, err := scope.ApexDomain(target)
	if err != nil {
		return decisions, fmt.Errorf("catchall apex: %w", err)
	}
	dormant, err := db.DormantHostnames(ctx, stagekit.MaxListRows)
	if err != nil {
		return decisions, err
	}

	baseliner := &catchall.Baseliner{
		Fetch:    deps.Fetch,
		Resolver: deps.Resolver,
		Markers:  deps.Sigs.WallMarkers,
		Probes:   cfg.Probes,
		Workers:  cfg.MaxWorkers,
		Rate:     cfg.MaxRequestsPerSecond,
		Burst:    cfg.Burst,
		Logger:   deps.Logger,
	}

	// Alive means resolved: the zone and match pools only carry hosts
	// the gate and crawl lists could act on. Dormant hosts are dead,
	// not broken, and never re-probed.
	aliveHosts := make([]string, 0, len(decisions))
	customerHosts := make([]string, 0, len(decisions))
	decisionByHost := make(map[string]*gate.Decision, len(decisions))
	for i := range decisions {
		hostname := strings.ToLower(decisions[i].Hostname)
		decisionByHost[hostname] = &decisions[i]
		if dormant[hostname] {
			continue
		}
		aliveHosts = append(aliveHosts, hostname)
		// The probe pool admits full-action customers only: record
		// actions are touch policies or protected classes, and a
		// wildcard-pattern name is a shape, not a resolvable host.
		if decisions[i].Class == gate.ClassCustomer &&
			decisions[i].Action == gate.ActionFull {
			customerHosts = append(customerHosts, hostname)
		}
	}
	if len(aliveHosts) == 0 {
		progress.SetStage(ctx, "catchall", 0, 0)
		progress.Logf(ctx, "catchall", "info", target, "catchall done",
			"0 zones, 0 baselined, 0 matched hosts")
		return decisions, nil
	}

	zones := catchall.ZoneCandidates(aliveHosts, apex)
	// A zone outside the run's scope is a hole, not a candidate: the
	// baseline probes synthesize names under the zone, so candidacy
	// follows a synthesized probe child (CoversZone), not the zone
	// name the apex rule would always admit.
	inScopeZones := make([]string, 0, len(zones))
	for _, zone := range zones {
		if matcher.CoversZone(zone) {
			inScopeZones = append(inScopeZones, zone)
		}
	}
	zones = inScopeZones
	progress.SetStage(ctx, "catchall", 0, len(zones))

	// Pass 1: baseline every candidate zone and record its verdict.
	// The row lands before matching so a cancel keeps the evidence.
	baselines := make(map[string]catchall.Baseline, len(zones))
	for index, zone := range zones {
		if ctx.Err() != nil {
			return decisions, ctx.Err()
		}
		baseline, baselineErr := baseliner.BaselineZone(ctx, zone)
		progress.SetStage(ctx, "catchall", index+1, len(zones))
		if baselineErr != nil {
			if ctx.Err() != nil {
				return decisions, ctx.Err()
			}
			progress.Logf(ctx, "catchall", "warn", zone, "zone baseline failed", "%v", baselineErr)
			continue
		}
		if !baseline.Exists && baseline.ProbesTotal > 0 && baseline.ProbesWall == baseline.ProbesTotal {
			progress.Logf(ctx, "catchall", "warn", zone, "wall suspected",
				"every probe answered like a challenge page; no baseline")
		}
		baselines[zone] = baseline
		if err := db.UpsertCatchAll(ctx, store.CatchAll{
			RunID:       runID,
			Zone:        zone,
			HasBaseline: baseline.Exists,
			Status:      baseline.Tuple.Status,
			Length:      baseline.Tuple.Length,
			Words:       baseline.Tuple.Words,
			Lines:       baseline.Tuple.Lines,
			NormLength:  baseline.Tuple.NormLen,
			ProbesTotal: baseline.ProbesTotal,
			ProbesWall:  baseline.ProbesWall,
			ProbesMatch: baseline.ProbesMatch,
		}); err != nil {
			return decisions, err
		}
		if !baseline.Exists {
			// A missing baseline changes behavior (no match pool for the
			// zone), so it stays a log event; a healthy baseline is data
			// in the catch_all table, not one row per zone.
			progress.Logf(ctx, "catchall", "warn", zone, "no baseline",
				"reason %s, probes %d, wall %d",
				baseline.Reason, baseline.ProbesTotal, baseline.ProbesWall)
		}
	}

	if len(baselines) == 0 {
		progress.SetStage(ctx, "catchall", 0, 0)
		progress.Logf(ctx, "catchall", "info", target, "catchall done",
			"%d zones, 0 baselined, 0 matched hosts", len(zones))
		return decisions, nil
	}

	// Pass 2: match customer hosts against their nearest zone WITH a
	// baseline. A zone without a baseline falls through to the next
	// enclosing baselined zone, never to nothing. Zones iterate in
	// sorted order for deterministic logging. Out-of-scope hosts stay
	// out of the match pool: a host the allowlist rejects neither
	// matches a zone nor becomes its representative.
	baselinedZones := make([]string, 0, len(baselines))
	for zone := range baselines {
		baselinedZones = append(baselinedZones, zone)
	}
	slices.Sort(baselinedZones)

	done := 0
	matchedTotal := 0
	for _, zone := range baselinedZones {
		if ctx.Err() != nil {
			return decisions, ctx.Err()
		}
		baseline := baselines[zone]
		matched, matchErr := baseliner.ZoneMatches(ctx, zone, baseline, stagekit.HostsUnderZone(zone, customerHosts))
		if matchErr != nil {
			if ctx.Err() != nil {
				return decisions, ctx.Err()
			}
			progress.Logf(ctx, "catchall", "warn", zone, "zone match failed", "%v", matchErr)
			matched = nil
		}
		representative := catchall.PickRepresentative(matched)

		row := store.CatchAll{
			RunID:          runID,
			Zone:           zone,
			HasBaseline:    baseline.Exists,
			Status:         baseline.Tuple.Status,
			Length:         baseline.Tuple.Length,
			Words:          baseline.Tuple.Words,
			Lines:          baseline.Tuple.Lines,
			NormLength:     baseline.Tuple.NormLen,
			ProbesTotal:    baseline.ProbesTotal,
			ProbesWall:     baseline.ProbesWall,
			ProbesMatch:    baseline.ProbesMatch,
			MatchedHosts:   len(matched),
			Representative: representative,
		}
		if err := db.UpsertCatchAll(ctx, row); err != nil {
			return decisions, err
		}
		matchedTotal += len(matched)
		if len(matched) > 0 {
			progress.Logf(ctx, "catchall", "info", zone, "catchall matches",
				"matched %d, representative %s", len(matched), representative)
		}

		// Demote every matched host except the representative. The
		// in-memory decisions slice changes so surface's class-based
		// list construction sees the suppression; the store rows carry
		// the same class and signal for the view.
		for _, host := range matched {
			if host == representative {
				continue
			}
			decision := decisionByHost[host]
			if decision == nil {
				continue
			}
			decision.Class = gate.ClassCatchAll
			// The policy layer is the single home for the action
			// decision: the demoted class re-enters Apply so force
			// lists keep governing (force_active promotes the host
			// back to a full crawl, force_inactive and unlisted stay
			// record-only), and the scope overlay still rejects it.
			*decision = policy.Apply(*decision)
			decision.Signal = fmt.Sprintf("catchall %s baseline match", zone)
			if err := db.SetSubdomainGate(ctx, host, string(gate.ClassCatchAll), decision.Signal); err != nil {
				return decisions, err
			}
		}

		done++
		progress.SetStage(ctx, "catchall", done, len(baselinedZones))
	}
	progress.Logf(ctx, "catchall", "info", target, "catchall done",
		"%d zones, %d baselined, %d matched hosts",
		len(zones), len(baselines), matchedTotal)
	return decisions, nil
}
