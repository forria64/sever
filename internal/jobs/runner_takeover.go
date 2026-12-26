package jobs

import (
	"context"
	"strings"

	"github.com/forria64/sever/internal/gate"
	"github.com/forria64/sever/internal/scout"
	"github.com/forria64/sever/internal/stagekit"
	"github.com/forria64/sever/internal/store"
	"github.com/forria64/sever/internal/takeover"
)

// stageTakeover confirms candidates from the scout CNAME stage.
// Out-of-scope hosts never confirm: the GET would be test traffic
// against a host the run's allowlist rejects.
func (r *StageRunner) stageTakeover(
	ctx context.Context, db *store.DB, runID int64, progress Progress,
	decisions []gate.Decision, target string,
) error {
	deps := r.Deps
	subdomains, err := db.ListSubdomains(ctx, "", deps.Config.Scout.TakeoverMaxSubdomains)
	if err != nil {
		return err
	}
	dnsRecords, err := db.ListDNS(ctx, "CNAME", stagekit.MaxListRows)
	if err != nil {
		return err
	}
	cnameByOwner := map[string]string{}
	for _, record := range dnsRecords {
		cnameByOwner[strings.ToLower(record.Owner)] = record.Value
	}
	outOfScope := map[string]bool{}
	for _, decision := range decisions {
		if decision.Action == gate.ActionOutOfScope {
			outOfScope[strings.ToLower(decision.Hostname)] = true
		}
	}

	confirmer := &takeover.Confirmer{Client: deps.Fetch, Sets: deps.Sigs}
	var candidates []takeover.Candidate
	for _, row := range subdomains {
		cnameTarget, exists := cnameByOwner[strings.ToLower(row.Hostname)]
		if !exists || outOfScope[strings.ToLower(row.Hostname)] {
			continue
		}
		candidates = append(candidates, takeover.Candidate{
			Hostname: row.Hostname, CNAMETarget: cnameTarget,
		})
		if len(candidates) >= deps.Config.Scout.TakeoverMaxCandidates {
			break
		}
	}
	// One typed re-resolve per candidate target: NXDOMAIN absence is
	// the takeover evidence, so it must be fresh and typed, not
	// inherited from a stale resolution record.
	budget := scout.NewQueryBudget(deps.Config.Scout.MaxResolutionQueries)
	for i := range candidates {
		if !budget.Spend() {
			break
		}
		resolveCtx, cancel := context.WithTimeout(ctx, dnsQueryTimeout)
		_, resolveErr := deps.Resolver.LookupHost(resolveCtx, candidates[i].CNAMETarget)
		cancel()
		candidates[i].NXDomain = stagekit.IsTypedNXDomain(resolveErr)
	}
	progress.SetStage(ctx, "takeover", 0, len(candidates))
	results, err := confirmer.Run(ctx, candidates)
	if err != nil && ctx.Err() == nil {
		return err
	}
	progress.SetStage(ctx, "takeover", len(results), len(candidates))
	confirmed := 0
	for _, result := range results {
		if err := db.UpsertTakeover(ctx, store.Takeover{
			Hostname: result.Hostname, CNAMETarget: result.CNAMETarget,
			Service: result.Service, Viability: result.Viability,
			Confirmed: result.Confirmed, Evidence: result.Evidence,
		}, runID); err != nil {
			return err
		}
		if result.Confirmed {
			confirmed++
			progress.Logf(ctx, "takeover", "warn", result.Hostname, "takeover confirmed",
				"service %s, evidence %q", result.Service, result.Evidence)
		}
	}
	progress.Logf(ctx, "takeover", "info", target, "takeover done",
		"%d candidates, %d confirmed", len(candidates), confirmed)
	return nil
}
