package jobs

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/forria64/sever/internal/discovery"
	"github.com/forria64/sever/internal/ip"
	"github.com/forria64/sever/internal/scope"
	"github.com/forria64/sever/internal/store"
)

// stageIP resolves every discovered hostname, attributes unique IPs,
// and expands ASNs.
func (r *StageRunner) stageIP(
	ctx context.Context, db *store.DB, domain Domain, runID int64, progress Progress,
	matcher scope.Matcher,
) error {
	deps := r.Deps
	target := string(domain)
	attributor := &ip.Attributor{
		HTTP:            deps.Fetch.HTTP,
		RIPEstatTimeout: secondsToDuration(deps.Config.IP.RipestatTimeoutSeconds),
	}

	limit := deps.Config.IP.MaxUniqueIPs
	allHostnames, err := db.UnresolvedHostnames(ctx, 0)
	if err != nil {
		return err
	}
	hostnames := make([]string, 0, len(allHostnames))
	outOfScope := 0
	for _, hostname := range allHostnames {
		if !matcher.MatchesHost(hostname) {
			outOfScope++
			if err := db.SetSubdomainResolution(ctx, hostname, "out-of-scope"); err != nil {
				return err
			}
			continue
		}
		hostnames = append(hostnames, hostname)
	}
	if outOfScope > 0 {
		progress.Logf(ctx, "ip", "info", target, "out-of-scope hosts skipped",
			"%d names not resolved", outOfScope)
	}
	if len(hostnames) > limit {
		hostnames = hostnames[:limit]
		progress.Logf(ctx, "ip", "warn", target, "unresolved host cap applied",
			"%d hostnames dropped by max_unique_ips", len(allHostnames)-outOfScope-limit)
	}

	// Resolve every subdomain for real A/AAAA (paced by the same
	// budget semantics: one unit per candidate).
	budget := discovery.NewQueryBudget(deps.Config.Discovery.MaxResolutionQueries)
	type resolved struct {
		hostname string
		ips      []string
		status   string
	}
	resolutions := make([]resolved, 0, len(hostnames))
	skippedBudget := 0
	excludedResolved := 0
	var mu sync.Mutex
	group, groupCtx := errgroup.WithContext(ctx)
	group.SetLimit(deps.Config.IP.ResolveWorkers)
	for _, hostname := range hostnames {
		group.Go(func() error {
			if !budget.Spend() {
				mu.Lock()
				skippedBudget++
				resolutions = append(resolutions, resolved{hostname: hostname})
				mu.Unlock()
				return nil
			}
			addrs, err := resolveWithRetry(groupCtx, deps.Resolver, hostname,
				deps.Config.Gate.AttributionRetryCount,
				secondsToDuration(deps.Config.Gate.AttributionRetryBackoffSeconds))
			status := resolutionStatus(err, addrs)
			if status != "resolves" {
				mu.Lock()
				resolutions = append(resolutions, resolved{hostname: hostname, status: status})
				mu.Unlock()
				return nil
			}
			values := make([]string, 0, len(addrs))
			excluded := false
			for _, addr := range addrs {
				value := addr.String()
				parsed, parseErr := netip.ParseAddr(value)
				if parseErr == nil && matcher.ExcludesIP(parsed) {
					excluded = true
					continue
				}
				values = append(values, value)
			}
			if excluded {
				// Excludes win over hostname scope: a host that resolves
				// into an excluded CIDR is recorded out-of-scope and
				// neither stored nor attributed.
				status = "out-of-scope"
				values = nil
				mu.Lock()
				excludedResolved++
				mu.Unlock()
			}
			mu.Lock()
			resolutions = append(resolutions, resolved{hostname: hostname, ips: values, status: status})
			mu.Unlock()
			return nil
		})
	}
	_ = group.Wait()
	if skippedBudget > 0 {
		progress.Logf(ctx, "ip", "warn", target, "resolution budget exhausted",
			"%d hostnames skipped by max_resolution_queries", skippedBudget)
	}
	if excludedResolved > 0 {
		progress.Logf(ctx, "ip", "info", target, "excluded addresses skipped",
			"%d hostnames resolved into excluded CIDR ranges", excludedResolved)
	}
	for _, item := range resolutions {
		if item.status != "" {
			if err := db.SetSubdomainResolution(ctx, item.hostname, item.status); err != nil {
				return err
			}
		}
		if len(item.ips) > 0 {
			if err := db.SetSubdomainIPs(ctx, item.hostname, item.ips, runID); err != nil {
				return err
			}
			continue
		}
		if item.status == "nxdomain" {
			if err := db.MarkSubdomainDormant(ctx, item.hostname); err != nil {
				return err
			}
		}
	}

	// Dedupe unique addresses, cap by config prioritized by subdomain
	// count (simple first-come within the resolved set).
	var unique []string
	for _, item := range resolutions {
		unique = append(unique, ip.DedupeIPs(item.ips)...)
	}
	unique = ip.DedupeIPs(unique)
	if len(unique) > deps.Config.IP.MaxUniqueIPs {
		progress.Logf(ctx, "ip", "warn", target, "ip unique cap applied",
			"%d of %d IPs kept", deps.Config.IP.MaxUniqueIPs, len(unique))
		unique = unique[:deps.Config.IP.MaxUniqueIPs]
	}

	// The ip stage reports one unit throughout: hostnames. A hostname
	// finishes once its resolution is recorded and every unique address
	// it resolved to (within the unique cap) has been processed.
	uniqueSet := make(map[string]bool, len(unique))
	for _, addrString := range unique {
		uniqueSet[addrString] = true
	}
	ipHosts := map[string][]string{}
	hostPending := map[string]int{}
	for _, item := range resolutions {
		for _, addrString := range ip.DedupeIPs(item.ips) {
			if !uniqueSet[addrString] {
				continue
			}
			ipHosts[addrString] = append(ipHosts[addrString], item.hostname)
			hostPending[item.hostname]++
		}
	}
	doneHosts := 0
	for _, item := range resolutions {
		if hostPending[item.hostname] == 0 {
			doneHosts++
		}
	}
	progress.SetStage(ctx, "ip", doneHosts, len(hostnames))

	// InternetDB paced walker.
	internetdb := &ip.InternetDBClient{
		HTTP:     deps.Fetch.HTTP,
		Interval: time.Duration(float64(time.Second) / deps.Config.InternetDB.RequestsPerSecond),
		Backoff:  secondsToDuration(deps.Config.InternetDB.BackoffSeconds),
	}
	attributed := 0
	privateCount := 0
	failedCount := 0

	for _, addrString := range unique {
		addr, parseErr := netip.ParseAddr(addrString)
		if parseErr != nil {
			failedCount++
			doneHosts += completeHostnames(addrString, ipHosts, hostPending)
			progress.SetStage(ctx, "ip", doneHosts, len(hostnames))
			continue
		}
		if ip.IsPrivate(addr) {
			privateCount++
			progress.Logf(ctx, "ip", "info", addrString, "private range recorded",
				"never probed, no exception")
			doneHosts += completeHostnames(addrString, ipHosts, hostPending)
			progress.SetStage(ctx, "ip", doneHosts, len(hostnames))
			continue
		}
		attr, err := attributor.Attribute(ctx, addr)
		if err != nil {
			failedCount++
			progress.Logf(ctx, "ip", "warn", addrString, "attribution failed", "%v", err)
			doneHosts += completeHostnames(addrString, ipHosts, hostPending)
			progress.SetStage(ctx, "ip", doneHosts, len(hostnames))
			continue
		}
		if dbResult, err := internetdb.Lookup(ctx, addr); err == nil {
			attr.InternetDBPorts = dbResult.Ports
			attr.InternetDBCPEs = dbResult.CPEs
			attr.InternetDBTags = dbResult.Tags
		} else {
			progress.Logf(ctx, "ip", "warn", addrString, "internetdb degraded", "%v", err)
		}
		if err := db.UpsertIPRecord(ctx, store.IPRecord{
			IP: attr.IP, PTR: attr.PTR, ASN: attr.ASN, ASNName: attr.ASNName,
			Prefix: attr.Prefix, Country: attr.Country, Proxied: attr.Proxied,
			InternetDBPorts: attr.InternetDBPorts,
			InternetDBCPEs:  attr.InternetDBCPEs,
			InternetDBTags:  attr.InternetDBTags,
			Hosting:         hostingLabel(deps.Config.Gate.HostingASNOrgs, attr.ASNName),
		}, runID); err != nil {
			return err
		}
		// The done count covers every processed address, including
		// private and failed skips, so the stage counter reaches total.
		attributed++
		doneHosts += completeHostnames(addrString, ipHosts, hostPending)
		progress.SetStage(ctx, "ip", doneHosts, len(hostnames))
	}

	// ASN expansion: RIPEstat announced prefixes per unique ASN
	// (paced, fail-soft), then the PTR reverse sweep on its own budget
	// filtered to the target suffix.
	var expandedNames []string
	if err := r.expandASNs(ctx, db, progress, &expandedNames); err != nil {
		progress.Logf(ctx, "ip", "warn", target, "expansion failed", "%v", err)
	}
	for _, name := range expandedNames {
		if !strings.HasSuffix(strings.ToLower(name), "."+target) {
			continue
		}
		if err := db.UpsertSubdomain(ctx, name, []string{"expansion"}, timeNow(), runID); err != nil {
			return err
		}
	}
	if degraded := internetdb.Degraded(); len(degraded) > 0 {
		progress.Log(ctx, "ip", "warn", target, "internetdb unqueried addresses",
			strings.Join(degraded, ", "))
	}
	progress.Logf(ctx, "ip", "info", target, "ip done",
		"%d addresses, %d attributed, %d private, %d failed, %d expanded",
		len(unique), attributed, privateCount, failedCount, len(expandedNames))
	return nil
}

// completeHostnames marks one processed address as done for every
// hostname that resolved to it and returns how many finished.
func completeHostnames(addrString string, ipHosts map[string][]string, pending map[string]int) int {
	completed := 0
	for _, hostname := range ipHosts[addrString] {
		pending[hostname]--
		if pending[hostname] == 0 {
			completed++
		}
	}
	return completed
}

// expandASNs fetches announced prefixes per unique non-proxy ASN and
// runs the PTR reverse sweep over them. Proxy edges never carry lateral
// value: a Cloudflare-class edge serves millions of unrelated domains,
// so its PTR space is noise by construction. An ASN whose only
// attributed IPs are proxy edges skips the RIPEstat fetch and the
// reverse sweep entirely.
func (r *StageRunner) expandASNs(
	ctx context.Context, db *store.DB, progress Progress, expandedNames *[]string,
) error {
	deps := r.Deps
	attributor := &ip.Attributor{
		HTTP:            deps.Fetch.HTTP,
		RIPEstatTimeout: secondsToDuration(deps.Config.IP.RipestatTimeoutSeconds),
	}
	ipRecords, err := db.ListIPRecords(ctx, "", deps.Config.IP.MaxUniqueIPs)
	if err != nil {
		return err
	}
	nonProxyASN := map[int]bool{}
	for _, record := range ipRecords {
		if record.ASN != 0 && !record.Proxied {
			nonProxyASN[record.ASN] = true
		}
	}
	seenASN := map[int]bool{}
	for _, record := range ipRecords {
		if record.ASN == 0 || seenASN[record.ASN] {
			continue
		}
		seenASN[record.ASN] = true
		if !nonProxyASN[record.ASN] {
			continue
		}
		if err := paceCtx(ctx, secondsToDuration(deps.Config.IP.RipestatPaceSeconds)); err != nil {
			return err
		}
		result, err := attributor.RIPEstatPrefixes(ctx, record.ASN)
		if err != nil {
			progress.Logf(ctx, "ip", "warn", record.IP, "ripestat failed", "AS%d: %v", record.ASN, err)
			continue
		}
		progress.Logf(ctx, "ip", "info", record.IP, "reverse sweep started",
			"AS%d: %d announced prefixes, budget %d",
			record.ASN, len(result.Prefixes), deps.Config.IP.MaxReverseQueries)
		sweeper := &ip.SweepPrefixes{
			Resolver: ptrResolver{},
			Budget:   deps.Config.IP.MaxReverseQueries,
			Deadline: secondsToDuration(deps.Config.IP.SweepDeadlineSeconds),
		}
		names, _, _, sweepErr := sweeper.Run(ctx, result.Prefixes)
		if sweepErr != nil && !errors.Is(sweepErr, context.Canceled) {
			progress.Logf(ctx, "ip", "warn", record.IP, "reverse sweep disclosed coverage", "%v", sweepErr)
		}
		*expandedNames = append(*expandedNames, names...)
	}
	return nil
}

// ptrResolver adapts net.DefaultResolver to the ip.PTRResolver
// interface; the DNS upstream choice applies to forward lookups, while
// PTR walks the system resolver.
type ptrResolver struct{}

func (ptrResolver) LookupAddr(ctx context.Context, addr string) ([]string, error) {
	// One bounded query: the sweep budget caps query count, this caps
	// query duration, so a dead resolver path costs seconds instead of
	// blocking the expansion tail for the rest of the run.
	queryCtx, cancel := context.WithTimeout(ctx, ip.PtrQueryTimeout)
	defer cancel()
	return net.DefaultResolver.LookupAddr(queryCtx, addr)
}
