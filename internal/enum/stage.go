package enum

import (
	"context"

	"github.com/forria64/sever/internal/fetch"
	"github.com/forria64/sever/internal/gate"
	"github.com/forria64/sever/internal/scope"
	"github.com/forria64/sever/internal/signatures"
	"github.com/forria64/sever/internal/stagekit"
	"github.com/forria64/sever/internal/store"
)

// StageLimits carries the enum config values the stage needs.
type StageLimits struct {
	Enabled        bool
	MaxHosts       int
	MaxRequests    int
	BaselineProbes int
	MaxBodyBytes   int64
	RatePerSecond  float64
	Burst          int
	Jitter         float64
}

// StageInput carries everything the enum stage needs from the run.
type StageInput struct {
	DB        *store.DB
	RunID     int64
	Target    string
	Progress  stagekit.Progress
	Fetch     *fetch.Client
	Sigs      *signatures.Sets
	Matcher   scope.Matcher
	Decisions []gate.Decision
	Limits    StageLimits
}

// Run performs wordlist path enumeration on crawlable hosts when the
// enum lane is enabled.
func Run(ctx context.Context, in StageInput) error {
	progress := in.Progress
	cfg := in.Limits
	if !cfg.Enabled {
		progress.SetStage(ctx, "enum", 0, 0)
		return nil
	}
	if in.Sigs == nil || len(in.Sigs.EnumPaths) == 0 {
		progress.SetStage(ctx, "enum", 0, 0)
		return nil
	}
	candidates := make([]string, 0, len(in.Sigs.EnumPaths))
	for _, entry := range in.Sigs.EnumPaths {
		candidates = append(candidates, entry.Path)
	}
	target := in.Target
	hosts, err := stagekit.PrioritizedProbeHosts(
		ctx, in.DB, in.Decisions, progress, "enum", target)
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
	prober := &WordlistProber{
		Fetch:   in.Fetch,
		Markers: in.Sigs.WallMarkers,
		Limits: WordlistLimits{
			MaxRequests:    cfg.MaxRequests,
			BaselineProbes: cfg.BaselineProbes,
			MaxBodyBytes:   cfg.MaxBodyBytes,
			RatePerSecond:  cfg.RatePerSecond,
			Burst:          cfg.Burst,
			Jitter:         cfg.Jitter,
		},
		InScope: func(host string) bool { return in.Matcher.MatchesHost(host) },
		OnHit: func(hit WordlistHit) error {
			writeCtx := context.WithoutCancel(ctx)
			return in.DB.UpsertEnumPath(writeCtx, store.EnumPath{
				Hostname:       hit.Hostname,
				Path:           hit.Path,
				URL:            hit.URL,
				Kind:           hit.Kind,
				StatusCode:     hit.StatusCode,
				ContentType:    hit.ContentType,
				BodyBytes:      hit.BodyBytes,
				RedirectTo:     hit.RedirectTo,
				BaselineStatus: hit.BaselineStatus,
			}, in.RunID)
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
