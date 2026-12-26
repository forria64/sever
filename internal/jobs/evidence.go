package jobs

import (
	"context"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/forria64/sever/internal/gate"
	"github.com/forria64/sever/internal/scope"
	"github.com/forria64/sever/internal/scout"
	"github.com/forria64/sever/internal/store"
	"github.com/forria64/sever/internal/surface"
)

// seedScopeHosts upserts exact in-scope hostnames and the apex into the
// subdomain table so stageIP resolves ROE-named hosts even when
// enumeration misses them.
func (r *StageRunner) seedScopeHosts(
	ctx context.Context, db *store.DB, matcher scope.Matcher, domain Domain,
	runID int64, progress Progress,
) error {
	if !r.Deps.Config.Scout.ScopeSeedResolution {
		return nil
	}
	apex, err := scope.ApexDomain(string(domain))
	if err != nil {
		return err
	}
	var exact []string
	for _, entry := range matcher.Entries() {
		if entry.Kind != scope.KindExact || entry.Mode != scope.ModeInclude {
			continue
		}
		if !matcher.MatchesHost(entry.Text) {
			continue
		}
		exact = append(exact, entry.Text)
	}
	seeds := scout.ScopeSeedHosts(exact, apex)
	now := timeNow()
	inserted := 0
	for _, host := range seeds {
		if !matcher.MatchesHost(host) {
			continue
		}
		if err := db.UpsertSubdomain(ctx, host, []string{"scope-seed"}, now, runID); err != nil {
			return err
		}
		inserted++
	}
	if inserted > 0 {
		progress.Logf(ctx, "scout", "info", string(domain), "scope seeds",
			"%d hosts", inserted)
	}
	return nil
}

// prioritizedProbeHosts returns the run's crawlable, non-dormant hosts
// ordered api/graphql-tagged first, then alphabetical. A failed tag
// read logs a warning under stage and leaves the alphabetical order.
func prioritizedProbeHosts(
	ctx context.Context, db *store.DB, decisions []gate.Decision,
	progress Progress, stage, target string,
) ([]string, error) {
	hosts := splitGateHosts(decisions)
	dormant, err := db.DormantHostnames(ctx, maxListRows)
	if err != nil {
		return nil, err
	}
	hosts = dropDormant(hosts, dormant)
	tagPriority := map[string]bool{}
	if tags, tagErr := db.ListHostTags(ctx, "", maxListRows); tagErr != nil {
		progress.Logf(ctx, stage, "warn", target,
			"host tag read failed", "%s host priority disabled: %v", stage, tagErr)
	} else {
		for _, row := range tags {
			if row.Tag == "api" || row.Tag == "graphql" {
				tagPriority[strings.ToLower(row.Hostname)] = true
			}
		}
	}
	sort.SliceStable(hosts, func(i, j int) bool {
		pi := tagPriority[strings.ToLower(hosts[i])]
		pj := tagPriority[strings.ToLower(hosts[j])]
		if pi != pj {
			return pi
		}
		return hosts[i] < hosts[j]
	})
	return hosts, nil
}

// stageSpec probes well-known API spec paths on crawlable hosts and
// persists specs, routes, parameters, and api tags.
func (r *StageRunner) stageSpec(
	ctx context.Context, db *store.DB, domain Domain, runID int64,
	progress Progress, decisions []gate.Decision, matcher scope.Matcher,
) error {
	cfg := r.Deps.Config.Surface
	if !cfg.SpecProbeEnabled {
		progress.SetStage(ctx, "spec", 0, 0)
		return nil
	}
	hosts, err := prioritizedProbeHosts(ctx, db, decisions, progress, "spec", string(domain))
	if err != nil {
		return err
	}
	if cfg.SpecProbeMaxHosts > 0 && len(hosts) > cfg.SpecProbeMaxHosts {
		progress.Logf(ctx, "spec", "warn", string(domain), "spec host cap applied",
			"%d of %d hosts", cfg.SpecProbeMaxHosts, len(hosts))
	}
	progress.SetStage(ctx, "spec", 0, len(hosts))
	findings := surface.ProbeSpecs(ctx, r.Deps.Fetch, r.Deps.Sigs, surface.SpecProbeLimits{
		Enabled:           cfg.SpecProbeEnabled,
		MaxHosts:          cfg.SpecProbeMaxHosts,
		MaxPathsPerHost:   cfg.SpecProbePathsPerHost,
		MaxBodyBytes:      cfg.SpecBodyMaxBytes,
		MaxRoutes:         cfg.MaxSpecRoutes,
		MaxParamsPerRoute: cfg.MaxSpecParamsPerRoute,
		RatePerSecond:     cfg.MaxRequestsPerSecond,
		Burst:             cfg.Burst,
		Jitter:            cfg.CrawlJitter,
	}, hosts, func(host string) bool { return matcher.MatchesHost(host) })
	paramsCap := cfg.MaxParamsPerSource
	processed := 0
	for _, finding := range findings {
		spec := finding.Spec
		if err := db.UpsertSpec(ctx, spec, runID); err != nil {
			progress.SetStage(ctx, "spec", processed, len(hosts))
			return err
		}
		for _, route := range finding.Routes {
			route.SpecURL = spec.URL
			if err := db.UpsertSpecRoute(ctx, route, runID); err != nil {
				progress.SetStage(ctx, "spec", processed, len(hosts))
				return err
			}
		}
		seenParams := map[string]bool{}
		for _, param := range finding.Params {
			key := param.Name + "\x00" + param.Location
			if seenParams[key] || (paramsCap > 0 && len(seenParams) >= paramsCap) {
				continue
			}
			seenParams[key] = true
			param.Hostname = spec.Hostname
			param.SourceURL = spec.URL
			if err := db.UpsertParam(ctx, param, runID); err != nil {
				progress.SetStage(ctx, "spec", processed, len(hosts))
				return err
			}
		}
		for _, hit := range finding.Endpoints {
			host, _ := endpointHostAndPath(hit.Endpoint, spec.URL)
			inScope := hit.InScope || matcher.MatchesHost(host)
			if err := db.UpsertEndpoint(ctx, hit.Endpoint, spec.URL, inScope, runID); err != nil {
				progress.SetStage(ctx, "spec", processed, len(hosts))
				return err
			}
		}
		if finding.Parsed {
			if err := db.UpsertHostTag(ctx, store.HostTagRow{
				Hostname: spec.Hostname, Tag: "api", Source: "spec",
			}, runID); err != nil {
				progress.SetStage(ctx, "spec", processed, len(hosts))
				return err
			}
		}
		processed++
		progress.SetStage(ctx, "spec", processed, len(hosts))
	}
	progress.SetStage(ctx, "spec", len(hosts), len(hosts))
	progress.Logf(ctx, "spec", "info", string(domain), "spec probe done",
		"%d hosts, %d findings", len(hosts), len(findings))
	return nil
}

// refreshHostTags derives and replaces host tags from crawl, form,
// route, endpoint, enum, and spec existence evidence plus DNS CNAMEs
// and ports. Tags are derived current state: tags that disappeared
// from the evidence are removed, while surviving tags keep their
// original first_run_id so delta reporting does not re-report them.
func (r *StageRunner) refreshHostTags(ctx context.Context, db *store.DB, runID int64) error {
	deps := r.Deps
	subdomains, err := db.ListSubdomains(ctx, "", maxListRows)
	if err != nil {
		return err
	}
	pathCap := deps.Config.Surface.MaxHostTagPathsPerHost
	pathsByHost := map[string][]string{}
	addPath := func(host, path string) {
		host = strings.ToLower(host)
		if host == "" {
			return
		}
		if pathCap > 0 && len(pathsByHost[host]) >= pathCap {
			return
		}
		pathsByHost[host] = append(pathsByHost[host], path)
	}
	endpoints, err := db.ListEndpoints(ctx, "", maxListRows)
	if err != nil {
		return err
	}
	for _, endpoint := range endpoints {
		host, path := endpointHostAndPath(endpoint.Endpoint, endpoint.BundleURL)
		addPath(host, path)
	}
	routes, err := db.ListRoutes(ctx, maxListRows)
	if err != nil {
		return err
	}
	for _, route := range routes {
		addPath(surface.URLHost(route.BundleURL), route.Route)
	}
	forms, err := db.ListForms(ctx, "", maxListRows)
	if err != nil {
		return err
	}
	for _, form := range forms {
		addPath(surface.URLHost(form.PageURL), surface.URLPath(form.Action))
	}
	enumPaths, err := db.ListEnumPaths(ctx, "", maxListRows)
	if err != nil {
		return err
	}
	for _, hit := range enumPaths {
		addPath(hit.Hostname, hit.Path)
	}
	cnames := map[string][]string{}
	dnsRecords, err := db.ListDNS(ctx, "CNAME", maxListRows)
	if err != nil {
		return err
	}
	for _, record := range dnsRecords {
		owner := strings.ToLower(record.Owner)
		cnames[owner] = append(cnames[owner], record.Value)
	}
	portsByHost := map[string][]int{}
	addPort := func(host string, port int) {
		host = strings.ToLower(host)
		if host == "" || port <= 0 {
			return
		}
		portsByHost[host] = append(portsByHost[host], port)
	}
	ports, err := db.ListPorts(ctx, "", maxListRows)
	if err != nil {
		return err
	}
	for _, port := range ports {
		for _, host := range port.Hostnames {
			addPort(host, port.Port)
		}
	}
	ipRecords, err := db.ListIPRecords(ctx, "", maxListRows)
	if err != nil {
		return err
	}
	portsByIP := map[string][]int{}
	for _, record := range ipRecords {
		for _, portText := range record.InternetDBPorts {
			if port, parseErr := strconv.Atoi(portText); parseErr == nil {
				portsByIP[record.IP] = append(portsByIP[record.IP], port)
			}
		}
	}
	specHosts := map[string]bool{}
	specs, err := db.ListSpecs(ctx, "", maxListRows)
	if err != nil {
		return err
	}
	for _, spec := range specs {
		specHosts[strings.ToLower(spec.Hostname)] = true
	}
	var tagRows []store.HostTagRow
	for _, row := range subdomains {
		host := strings.ToLower(row.Hostname)
		portsForHost := append([]int{}, portsByHost[host]...)
		for _, ip := range row.IPs {
			portsForHost = append(portsForHost, portsByIP[ip]...)
		}
		hits := surface.DeriveHostTags(host, pathsByHost[host], cnames[host],
			portsForHost, deps.Sigs)
		for _, hit := range hits {
			tagRows = append(tagRows, store.HostTagRow{
				Hostname: host, Tag: hit.Tag, Source: hit.Source,
			})
		}
		if specHosts[host] {
			tagRows = append(tagRows, store.HostTagRow{
				Hostname: host, Tag: "api", Source: "spec",
			})
		}
	}
	return db.ReplaceHostTags(ctx, tagRows, runID)
}

func endpointHostAndPath(endpoint, bundleURL string) (string, string) {
	parsed, err := url.Parse(endpoint)
	if err == nil && parsed.Host != "" {
		return parsed.Hostname(), parsed.Path
	}
	return surface.URLHost(bundleURL), endpoint
}
