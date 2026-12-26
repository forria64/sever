package jobs

import (
	"context"

	"github.com/forria64/sever/internal/gate"
	"github.com/forria64/sever/internal/scope"
	"github.com/forria64/sever/internal/store"
	"github.com/forria64/sever/internal/surface"
)

// stageEnum runs wordlist path enumeration on crawlable hosts when the
// [enum] lane is enabled. Candidates come from the [[enum_path]]
// signature table. Hosts are prioritized by api/graphql host tags,
// then alphabetical; the host cap bounds the probe set, and the prober
// enforces scope and the request budget for the pass.
func (r *StageRunner) stageEnum(
	ctx context.Context, db *store.DB, domain Domain, runID int64,
	progress Progress, decisions []gate.Decision, matcher scope.Matcher,
) error {
	cfg := r.Deps.Config.Enum
	if !cfg.Enabled {
		progress.SetStage(ctx, "enum", 0, 0)
		return nil
	}
	if r.Deps.Sigs == nil || len(r.Deps.Sigs.EnumPaths) == 0 {
		progress.SetStage(ctx, "enum", 0, 0)
		return nil
	}
	candidates := make([]string, 0, len(r.Deps.Sigs.EnumPaths))
	for _, entry := range r.Deps.Sigs.EnumPaths {
		candidates = append(candidates, entry.Path)
	}
	target := string(domain)
	hosts, err := prioritizedProbeHosts(ctx, db, decisions, progress, "enum", target)
	if err != nil {
		return err
	}
	if len(hosts) == 0 {
		progress.SetStage(ctx, "enum", 0, 0)
		return nil
	}
	if len(hosts) > cfg.MaxHosts {
		progress.Logf(ctx, "enum", "warn", target, "enum host cap applied",
			"%d of %d hosts", cfg.MaxHosts, len(hosts))
		hosts = hosts[:cfg.MaxHosts]
	}
	total := len(hosts)
	progress.SetStage(ctx, "enum", 0, total)
	progress.Logf(ctx, "enum", "info", target, "wordlist enumeration started",
		"%d hosts, %d paths", total, len(candidates))
	done := 0
	prober := &surface.WordlistProber{
		Fetch:   r.Deps.Fetch,
		Markers: r.Deps.Sigs.WallMarkers,
		Limits: surface.WordlistLimits{
			MaxRequests:    cfg.MaxRequests,
			BaselineProbes: cfg.BaselineProbes,
			MaxBodyBytes:   cfg.MaxBodyBytes,
			RatePerSecond:  cfg.MaxRequestsPerSecond,
			Burst:          cfg.Burst,
			Jitter:         cfg.Jitter,
		},
		InScope: func(host string) bool { return matcher.MatchesHost(host) },
		OnHit: func(hit surface.WordlistHit) error {
			return db.UpsertEnumPath(ctx, store.EnumPath{
				Hostname:       hit.Hostname,
				Path:           hit.Path,
				URL:            hit.URL,
				Kind:           hit.Kind,
				StatusCode:     hit.StatusCode,
				ContentType:    hit.ContentType,
				BodyBytes:      hit.BodyBytes,
				RedirectTo:     hit.RedirectTo,
				BaselineStatus: hit.BaselineStatus,
			}, runID)
		},
		OnHost: func(string) {
			done++
			progress.SetStage(ctx, "enum", done, total)
		},
		Logf: func(level, host, event, format string, args ...any) {
			progress.Logf(ctx, "enum", level, host, event, format, args...)
		},
	}
	summary, err := prober.Probe(ctx, hosts, candidates)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return err
	}
	progress.SetStage(ctx, "enum", done, total)
	progress.Logf(ctx, "enum", "info", target, "wordlist enumeration done",
		"%d hits, %d requests, %d hosts probed, %d walled, %d skipped",
		summary.Hits, summary.Requests, summary.HostsProbed, summary.HostsWall, summary.HostsSkipped)
	if summary.RateLimited {
		progress.Logf(ctx, "enum", "warn", target, "rate limited",
			"HTTP 429 stopped the pass after %d requests", summary.Requests)
	}
	if summary.BudgetExhausted {
		progress.Logf(ctx, "enum", "warn", target, "request budget exhausted",
			"%d requests", summary.Requests)
	}
	return nil
}
