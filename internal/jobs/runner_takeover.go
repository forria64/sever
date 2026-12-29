package jobs

import (
	"context"
	"strings"

	"github.com/forria64/sever/internal/discovery"
	"github.com/forria64/sever/internal/gate"
	"github.com/forria64/sever/internal/pacing"
	"github.com/forria64/sever/internal/stagekit"
	"github.com/forria64/sever/internal/store"
	"github.com/forria64/sever/internal/takeover"
)

// stageTakeover confirms candidates from the discovery CNAME stage.
// Out-of-scope hosts never confirm: the GET would be test traffic
// against a host the run's allowlist rejects.
func (r *StageRunner) stageTakeover(
	ctx context.Context, db *store.DB, runID int64, progress Progress,
	decisions []gate.Decision, target string,
) error {
	deps := r.Deps
	subdomainLimit := deps.Config.Discovery.TakeoverMaxSubdomains
	subdomains, err := db.ListSubdomains(ctx, "", subdomainLimit+1)
	if err != nil {
		return err
	}
	if len(subdomains) > subdomainLimit {
		dropped := len(subdomains) - subdomainLimit
		if total, countErr := db.CountSubdomains(ctx, ""); countErr == nil && total > subdomainLimit {
			dropped = total - subdomainLimit
		}
		subdomains = subdomains[:subdomainLimit]
		progress.Logf(ctx, "takeover", "warn", target, "takeover subdomain cap applied",
			"%d subdomains dropped by takeover_max_subdomains", dropped)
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

	confirmer := &takeover.Confirmer{
		Client: deps.Fetch,
		Sets:   deps.Sigs,
		Limiter: pacing.NewThrottle(
			deps.Config.Discovery.TakeoverRequestsPerSecond, 1, 0),
	}
	var candidates []takeover.Candidate
	skippedCandidates := 0
	for _, row := range subdomains {
		cnameTarget, exists := cnameByOwner[strings.ToLower(row.Hostname)]
		if !exists || outOfScope[strings.ToLower(row.Hostname)] {
			continue
		}
		if len(candidates) >= deps.Config.Discovery.TakeoverMaxCandidates {
			skippedCandidates++
			continue
		}
		candidates = append(candidates, takeover.Candidate{
			Hostname: row.Hostname, CNAMETarget: cnameTarget,
		})
	}
	if skippedCandidates > 0 {
		progress.Logf(ctx, "takeover", "warn", target, "takeover candidate cap applied",
			"%d candidates dropped by takeover_max_candidates", skippedCandidates)
	}
	// One typed re-resolve per candidate target: NXDOMAIN absence is
	// the takeover evidence, so it must be fresh and typed, not
	// inherited from a stale resolution record.
	budget := discovery.NewQueryBudget(deps.Config.Discovery.MaxResolutionQueries)
	for i := range candidates {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !budget.Spend() {
			progress.Logf(ctx, "takeover", "warn", target, "takeover resolution budget exhausted",
				"%d of %d candidates re-resolved", i, len(candidates))
			break
		}
		resolveCtx, cancel := context.WithTimeout(ctx, dnsQueryTimeout)
		_, resolveErr := deps.Resolver.LookupHost(resolveCtx, candidates[i].CNAMETarget)
		cancel()
		candidates[i].NXDomain = stagekit.IsTypedNXDomain(resolveErr)
	}
	progress.SetStage(ctx, "takeover", 0, len(candidates))
	results, err := confirmer.Run(ctx, candidates)
	writeCtx := context.WithoutCancel(ctx)
	progress.SetStage(writeCtx, "takeover", len(results), len(candidates))
	confirmed := 0
	for _, result := range results {
		if upsertErr := db.UpsertTakeover(writeCtx, store.Takeover{
			Hostname: result.Hostname, CNAMETarget: result.CNAMETarget,
			Service: result.Service, Viability: result.Viability,
			Confirmed: result.Confirmed, Evidence: result.Evidence,
		}, runID); upsertErr != nil {
			return upsertErr
		}
		if result.Confirmed {
			confirmed++
			progress.Logf(writeCtx, "takeover", "warn", result.Hostname, "takeover confirmed",
				"service %s, evidence %q", result.Service, result.Evidence)
		}
	}
	progress.Logf(writeCtx, "takeover", "info", target, "takeover done",
		"%d candidates, %d confirmed", len(candidates), confirmed)
	return err
}
