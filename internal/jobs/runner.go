package jobs

import (
	"context"
	"fmt"
	"log/slog"
	"reflect"

	"github.com/forria64/sever/internal/cidrs"
	"github.com/forria64/sever/internal/config"
	"github.com/forria64/sever/internal/cve"
	"github.com/forria64/sever/internal/discovery"
	"github.com/forria64/sever/internal/enum"
	"github.com/forria64/sever/internal/fetch"
	"github.com/forria64/sever/internal/gate"
	"github.com/forria64/sever/internal/nmap"
	"github.com/forria64/sever/internal/pulse"
	"github.com/forria64/sever/internal/render"
	"github.com/forria64/sever/internal/scope"
	"github.com/forria64/sever/internal/signatures"
	"github.com/forria64/sever/internal/spec"
	"github.com/forria64/sever/internal/store"
)

// RenderEngine is the headless render lane contract consumed by the
// surface stage: a renderer plus its shared per-host throttle and a
// Close the stage owns. It is an interface so stage wiring can be
// tested with a fake engine.
type RenderEngine interface {
	render.Renderer
	Throttle() *render.Throttle
	Close() error
}

// RenderFactory builds the run's render engine on invocation; nil
// means the lane is disabled. The factory is invoked once per run.
type RenderFactory func() (RenderEngine, error)

// renderEngineIsNil treats both a nil interface and an interface holding
// a typed-nil pointer as absent, so a factory cannot pass a nil engine
// past the guard into Throttle or Close.
func renderEngineIsNil(engine RenderEngine) bool {
	if engine == nil {
		return true
	}
	value := reflect.ValueOf(engine)
	switch value.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return value.IsNil()
	default:
		return false
	}
}

// StageDeps is the full wiring the runner needs: built once at startup
// by cmd/sever (the composition root).
type StageDeps struct {
	Config   *config.Config
	Sigs     *signatures.Sets
	Fetch    *fetch.Client
	Logger   *slog.Logger
	Resolver discovery.Resolver
	Scanner  nmap.Scanner
	Passer   *cve.Passer
	// CIDRs serves the dynamic proxy feed prefixes. Nil (or a zero
	// Fetcher) means static attribution CIDRs only.
	CIDRs *cidrs.Fetcher
	// Render builds the headless render engine on invocation; nil
	// (the lane disabled in config) keeps the lane off. The stage
	// invokes it once per run and owns the engine's Close.
	Render RenderFactory
}

// StageRunner implements the Runner seam by composing the real
// stages.
type StageRunner struct {
	Deps StageDeps
}

// Run drives one run: discovery (passive enum, archives, DNS, mail, RDAP,
// then IP attribution, then the gate), catchall (the wildcard baselines),
// surface (the per-IP crawl dispatch plus optional lane C), spec (the
// API spec probe), enum (the signature wordlist path enumeration),
// pulse (the liveness probes), takeover (the candidate confirmations),
// and cve (the paced inventory pass). scope carries the run's include
// entries and scopeExclude the exclusions; both empty falls back to
// the stored scope or the apex default. Per-host fail-soft throughout;
// cancel means stop-and-keep.
func (r *StageRunner) Run(
	ctx context.Context, db *store.DB, domain Domain, runID int64,
	scopeIncludes, scopeExclude []string, progress Progress,
) error {
	deps := r.Deps
	matcher, err := r.resolveScope(ctx, db, string(domain), scopeIncludes, scopeExclude, progress)
	if err != nil {
		return fmt.Errorf("scope: %w", err)
	}
	if err := r.seedScopeHosts(ctx, db, matcher, domain, runID, progress); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		progress.Logf(ctx, "discovery", "warn", string(domain), "scope seed failed", "%v", err)
	}

	// Stage 1: passive. Enum, archives, DNS sweep, wildcard, mail,
	// RDAP concurrently; then IP attribution; then the gate.
	progress.SetStage(ctx, "discovery", 0, 0)
	if err := r.stageDiscovery(ctx, db, domain, runID, progress); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		progress.Logf(ctx, "discovery", "error", string(domain), "discovery failed", "%v", err)
	}
	progress.SetStage(ctx, "ip", 0, 0)
	if err := r.stageIP(ctx, db, domain, runID, progress, matcher); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		progress.Logf(ctx, "ip", "error", string(domain), "attribution failed", "%v", err)
	}

	progress.SetStage(ctx, "gate", 0, 0)
	decisions, err := r.stageGate(ctx, db, progress, matcher, string(domain))
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return fmt.Errorf("gate: %w", err)
	}

	// Stage 2: content catch-all baselines, then the active lanes in
	// parallel.
	progress.SetStage(ctx, "catchall", 0, 0)
	policy := gate.NewPolicy(gate.PolicyOptions{
		ForceActive:   deps.Config.Gate.ForceActive,
		ForceInactive: deps.Config.Gate.ForceInactive,
	}, matcher)
	decisions, err = r.stageCatchall(ctx, db, domain, runID, progress, decisions, policy, matcher)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		progress.Logf(ctx, "catchall", "error", string(domain), "catchall failed", "%v", err)
	}

	progress.SetStage(ctx, "surface", 0, 0)
	crawlFailed, surfaceErr := r.stageSurface(ctx, db, domain, runID, progress, decisions, matcher)
	if surfaceErr != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		progress.Logf(ctx, "surface", "error", string(domain), "surface failed", "%v", surfaceErr)
		progress.Logf(ctx, "surface", "warn", string(domain), "host tags kept",
			"surface stage failed; previous tags retained")
	} else if err := r.refreshHostTags(ctx, db, runID); err != nil {
		progress.Logf(ctx, "surface", "warn", string(domain), "host tag refresh failed", "%v", err)
	}

	progress.SetStage(ctx, "spec", 0, 0)
	surfaceCfg := deps.Config.Surface
	specErr := spec.Run(ctx, spec.StageInput{
		DB: db, RunID: runID, Target: string(domain), Progress: progress,
		Fetch: deps.Fetch, Sigs: deps.Sigs, Matcher: matcher, Decisions: decisions,
		Limits: spec.SpecProbeLimits{
			Enabled:           surfaceCfg.SpecProbeEnabled,
			MaxHosts:          surfaceCfg.SpecProbeMaxHosts,
			MaxPathsPerHost:   surfaceCfg.SpecProbePathsPerHost,
			MaxBodyBytes:      surfaceCfg.SpecBodyMaxBytes,
			MaxRoutes:         surfaceCfg.MaxSpecRoutes,
			MaxParamsPerRoute: surfaceCfg.MaxSpecParamsPerRoute,
			RatePerSecond:     surfaceCfg.MaxRequestsPerSecond,
			Burst:             surfaceCfg.Burst,
			Jitter:            surfaceCfg.CrawlJitter,
		},
		ParamsCap: surfaceCfg.MaxParamsPerSource,
	})
	if specErr != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		progress.Logf(ctx, "spec", "error", string(domain), "spec failed", "%v", specErr)
		progress.Logf(ctx, "spec", "warn", string(domain), "host tags kept",
			"spec stage failed; previous tags retained")
	} else if err := r.refreshHostTags(ctx, db, runID); err != nil {
		progress.Logf(ctx, "spec", "warn", string(domain), "host tag refresh failed", "%v", err)
	}

	progress.SetStage(ctx, "enum", 0, 0)
	enumCfg := deps.Config.Enum
	enumErr := enum.Run(ctx, enum.StageInput{
		DB: db, RunID: runID, Target: string(domain), Progress: progress,
		Fetch: deps.Fetch, Sigs: deps.Sigs, Matcher: matcher, Decisions: decisions,
		Limits: enum.StageLimits{
			Enabled:        enumCfg.Enabled,
			MaxHosts:       enumCfg.MaxHosts,
			MaxRequests:    enumCfg.MaxRequests,
			BaselineProbes: enumCfg.BaselineProbes,
			MaxBodyBytes:   enumCfg.MaxBodyBytes,
			RatePerSecond:  enumCfg.MaxRequestsPerSecond,
			Burst:          enumCfg.Burst,
			Jitter:         enumCfg.Jitter,
		},
	})
	if enumErr != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		progress.Logf(ctx, "enum", "error", string(domain), "enum failed", "%v", enumErr)
		progress.Logf(ctx, "enum", "warn", string(domain), "host tags kept",
			"enum stage failed; previous tags retained")
	} else if err := r.refreshHostTags(ctx, db, runID); err != nil {
		progress.Logf(ctx, "enum", "warn", string(domain), "host tag refresh failed", "%v", err)
	}

	progress.SetStage(ctx, "pulse", 0, 0)
	pulseCfg := deps.Config.Surface
	if err := pulse.Run(ctx, pulse.StageInput{
		DB: db, RunID: runID, Target: string(domain), Progress: progress,
		Fetch: deps.Fetch, Sigs: deps.Sigs, Logger: deps.Logger,
		Decisions: decisions, CrawlFailed: crawlFailed,
		Limits: pulse.StageLimits{
			URLsCap:           pulseCfg.PulseURLsCap,
			HostCap:           pulseCfg.PulseHostCap,
			UnknownHosts:      pulseCfg.PulseUnknownHosts,
			RequestsPerSecond: pulseCfg.PulseRequestsPerSecond,
			Burst:             pulseCfg.Burst,
			Jitter:            pulseCfg.PulseJitter,
			MaxWorkers:        pulseCfg.PulseMaxWorkers,
		},
		Now: timeNow,
	}); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		progress.Logf(ctx, "pulse", "error", string(domain), "pulse failed", "%v", err)
	}

	// Stage 3: takeover confirmation, then the CVE pass.
	progress.SetStage(ctx, "takeover", 0, 0)
	if err := r.stageTakeover(ctx, db, runID, progress, decisions, string(domain)); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		progress.Logf(ctx, "takeover", "error", string(domain), "takeover failed", "%v", err)
	}

	// The cve stage owns its counter: evaluated products out of the
	// merged product inventory.
	if err := r.stageCVE(ctx, db, domain, progress, runID); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		progress.Logf(ctx, "cve", "error", string(domain), "cve pass failed", "%v", err)
	}

	if err := db.TrimRuns(ctx, deps.Config.Logs.KeepRuns); err != nil {
		progress.Logf(ctx, "cve", "warn", "", "run trim failed", "%v", err)
	}
	return db.CompleteRun(ctx, runID, timeNow())
}

// resolveScope turns the run's scope input into the policy matcher.
// Explicit entries parse against the run apex (the spawn already
// persisted them); both lists empty falls back to the stored scope,
// and a target that never carried scope gets the apex default, which
// matches the pre-scope behavior.
func (r *StageRunner) resolveScope(
	ctx context.Context, db *store.DB, target string,
	scopeEntries, scopeExclude []string, progress Progress,
) (scope.Matcher, error) {
	apex, apexErr := scope.ApexDomain(target)
	if apexErr != nil {
		return scope.Matcher{}, fmt.Errorf("apex for %s: %w", target, apexErr)
	}
	if len(scopeEntries) > 0 || len(scopeExclude) > 0 {
		matcher, err := scope.Parse(scopeEntries, scopeExclude, apex)
		if err != nil {
			return scope.Matcher{}, err
		}
		includes, excludes := countModes(matcher)
		progress.Logf(ctx, "discovery", "info", target, "scope accepted",
			"%d includes, %d excludes", includes, excludes)
		return matcher, nil
	}
	matcher, storedCount, err := storedScopeMatcher(ctx, db, apex)
	if err != nil {
		return scope.Matcher{}, err
	}
	if storedCount > 0 {
		progress.Logf(ctx, "discovery", "info", target, "scope resumed",
			"%d stored entries", storedCount)
	}
	return matcher, nil
}

// countModes returns the include and exclude entry counts of a matcher.
func countModes(matcher scope.Matcher) (int, int) {
	includes, excludes := 0, 0
	for _, entry := range matcher.Entries() {
		if entry.Mode == scope.ModeExclude {
			excludes++
			continue
		}
		includes++
	}
	return includes, excludes
}
