package spec

import (
	"context"
	"net/url"

	"github.com/forria64/sever/internal/extract"
	"github.com/forria64/sever/internal/fetch"
	"github.com/forria64/sever/internal/gate"
	"github.com/forria64/sever/internal/scope"
	"github.com/forria64/sever/internal/signatures"
	"github.com/forria64/sever/internal/stagekit"
	"github.com/forria64/sever/internal/store"
)

// StageInput carries everything the spec stage needs from the run.
type StageInput struct {
	DB        *store.DB
	RunID     int64
	Target    string
	Progress  stagekit.Progress
	Fetch     *fetch.Client
	Sigs      *signatures.Sets
	Matcher   scope.Matcher
	Decisions []gate.Decision
	Limits    SpecProbeLimits
	ParamsCap int
}

// Run probes well-known API spec paths on crawlable hosts and
// persists specs, routes, parameters, and api tags.
func Run(ctx context.Context, in StageInput) error {
	progress := in.Progress
	if !in.Limits.Enabled {
		progress.SetStage(ctx, "spec", 0, 0)
		return nil
	}
	hosts, err := stagekit.PrioritizedProbeHosts(
		ctx, in.DB, in.Decisions, progress, "spec", in.Target)
	if err != nil {
		return err
	}
	if in.Limits.MaxHosts > 0 && len(hosts) > in.Limits.MaxHosts {
		progress.Logf(ctx, "spec", "warn", in.Target, "spec host cap applied",
			"%d of %d hosts", in.Limits.MaxHosts, len(hosts))
		hosts = hosts[:in.Limits.MaxHosts]
	}
	progress.SetStage(ctx, "spec", 0, len(hosts))
	result, err := ProbeSpecs(ctx, in.Fetch, in.Sigs, in.Limits, hosts,
		func(host string) bool { return in.Matcher.MatchesHost(host) })
	if err != nil {
		return err
	}
	if result.HostsSkipped > 0 || result.PathsSkipped > 0 ||
		result.RoutesSkipped > 0 || result.ParamsSkipped > 0 ||
		result.EndpointsSkipped > 0 || result.BodiesTruncated > 0 {
		progress.Logf(ctx, "spec", "warn", in.Target, "spec coverage truncated",
			"skipped hosts=%d paths=%d routes=%d params=%d endpoints=%d truncated_bodies=%d",
			result.HostsSkipped, result.PathsSkipped, result.RoutesSkipped,
			result.ParamsSkipped, result.EndpointsSkipped, result.BodiesTruncated)
	}
	findings := result.Findings
	paramsCap := in.ParamsCap
	paramsSkipped := 0
	processed := 0
	seenHosts := map[string]bool{}
	for _, finding := range findings {
		specDoc := finding.Spec
		if err := in.DB.UpsertSpec(ctx, specDoc, in.RunID); err != nil {
			progress.SetStage(ctx, "spec", processed, len(hosts))
			return err
		}
		for _, route := range finding.Routes {
			route.SpecURL = specDoc.URL
			if err := in.DB.UpsertSpecRoute(ctx, route, in.RunID); err != nil {
				progress.SetStage(ctx, "spec", processed, len(hosts))
				return err
			}
		}
		keptParams, findingSkipped := specParamsWithinCap(finding.Params, paramsCap)
		paramsSkipped += findingSkipped
		for _, param := range keptParams {
			param.Hostname = specDoc.Hostname
			param.SourceURL = specDoc.URL
			if err := in.DB.UpsertParam(ctx, param, in.RunID); err != nil {
				progress.SetStage(ctx, "spec", processed, len(hosts))
				return err
			}
		}
		for _, hit := range finding.Endpoints {
			host, _ := endpointHostAndPath(hit.Endpoint, specDoc.URL)
			inScope := hit.InScope || in.Matcher.MatchesHost(host)
			if err := in.DB.UpsertEndpoint(ctx, hit.Endpoint, specDoc.URL, inScope, in.RunID); err != nil {
				progress.SetStage(ctx, "spec", processed, len(hosts))
				return err
			}
		}
		if !seenHosts[specDoc.Hostname] {
			seenHosts[specDoc.Hostname] = true
			processed++
		}
		progress.SetStage(ctx, "spec", processed, len(hosts))
	}
	progress.SetStage(ctx, "spec", len(hosts), len(hosts))
	if paramsSkipped > 0 {
		progress.Logf(ctx, "spec", "warn", in.Target, "spec params cap applied",
			"%d params skipped by max_params_per_source", paramsSkipped)
	}
	progress.Logf(ctx, "spec", "info", in.Target, "spec probe done",
		"%d hosts, %d findings", len(hosts), len(findings))
	return nil
}

// specParamsWithinCap dedups params by name and location and applies
// the per-spec params cap, returning the kept rows and skipped unique
// count. A duplicate past the cap never increments the skipped count.
func specParamsWithinCap(params []store.PageParam, paramsCap int) ([]store.PageParam, int) {
	seen := map[string]bool{}
	kept := make([]store.PageParam, 0, len(params))
	skipped := 0
	for _, param := range params {
		key := param.Name + "\x00" + param.Location
		if seen[key] {
			continue
		}
		seen[key] = true
		if paramsCap > 0 && len(seen) > paramsCap {
			skipped++
			continue
		}
		kept = append(kept, param)
	}
	return kept, skipped
}

func endpointHostAndPath(endpoint, bundleURL string) (string, string) {
	parsed, err := url.Parse(endpoint)
	if err == nil && parsed.Host != "" {
		return parsed.Hostname(), parsed.Path
	}
	return extract.URLHost(bundleURL), endpoint
}
