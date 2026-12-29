package jobs

import (
	"context"
	"net/url"
	"strconv"
	"strings"

	"github.com/forria64/sever/internal/discovery"
	"github.com/forria64/sever/internal/extract"
	"github.com/forria64/sever/internal/scope"
	"github.com/forria64/sever/internal/stagekit"
	"github.com/forria64/sever/internal/store"
)

// seedScopeHosts upserts exact in-scope hostnames and the apex into the
// subdomain table so stageIP resolves ROE-named hosts even when
// enumeration misses them.
func (r *StageRunner) seedScopeHosts(
	ctx context.Context, db *store.DB, matcher scope.Matcher, domain Domain,
	runID int64, progress Progress,
) error {
	if !r.Deps.Config.Discovery.ScopeSeedResolution {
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
	seeds := discovery.ScopeSeedHosts(exact, apex)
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
		progress.Logf(ctx, "discovery", "info", string(domain), "scope seeds",
			"%d hosts", inserted)
	}
	return nil
}

// refreshHostTags derives and replaces host tags from crawl, form,
// route, endpoint, enum, and spec existence evidence plus DNS CNAMEs
// and ports. Tags are derived current state: tags that disappeared
// from the evidence are removed, while surviving tags keep their
// original first_run_id so delta reporting does not re-report them.
func (r *StageRunner) refreshHostTags(ctx context.Context, db *store.DB, runID int64) error {
	deps := r.Deps
	subdomains, err := db.ListSubdomains(ctx, "", stagekit.MaxListRows)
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
	endpoints, err := db.ListEndpoints(ctx, "", stagekit.MaxListRows)
	if err != nil {
		return err
	}
	for _, endpoint := range endpoints {
		host, path := endpointHostAndPath(endpoint.Endpoint, endpoint.BundleURL)
		addPath(host, path)
	}
	routes, err := db.ListRoutes(ctx, stagekit.MaxListRows)
	if err != nil {
		return err
	}
	for _, route := range routes {
		addPath(extract.URLHost(route.BundleURL), route.Route)
	}
	forms, err := db.ListForms(ctx, "", stagekit.MaxListRows)
	if err != nil {
		return err
	}
	for _, form := range forms {
		addPath(extract.URLHost(form.PageURL), extract.URLPath(form.Action))
	}
	enumPaths, err := db.ListEnumPaths(ctx, "", stagekit.MaxListRows)
	if err != nil {
		return err
	}
	for _, hit := range enumPaths {
		addPath(hit.Hostname, hit.Path)
	}
	cnames := map[string][]string{}
	dnsRecords, err := db.ListDNS(ctx, "CNAME", stagekit.MaxListRows)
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
	ports, err := db.ListPorts(ctx, "", stagekit.MaxListRows)
	if err != nil {
		return err
	}
	for _, port := range ports {
		for _, host := range port.Hostnames {
			addPort(host, port.Port)
		}
	}
	ipRecords, err := db.ListIPRecords(ctx, "", stagekit.MaxListRows)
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
	specs, err := db.ListSpecs(ctx, "", stagekit.MaxListRows)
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
		hits := extract.DeriveHostTags(host, pathsByHost[host], cnames[host],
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
	return extract.URLHost(bundleURL), endpoint
}
