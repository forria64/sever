package jobs

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/forria/sever/internal/catchall"
	"github.com/forria/sever/internal/cidrs"
	"github.com/forria/sever/internal/config"
	"github.com/forria/sever/internal/cve"
	"github.com/forria/sever/internal/fetch"
	"github.com/forria/sever/internal/gate"
	"github.com/forria/sever/internal/ip"
	"github.com/forria/sever/internal/nmap"
	"github.com/forria/sever/internal/scout"
	"github.com/forria/sever/internal/signatures"
	"github.com/forria/sever/internal/store"
	"github.com/forria/sever/internal/surface"
	"github.com/forria/sever/internal/takeover"
)

// StageDeps is the full wiring the runner needs: built once at startup
// by cmd/sever (the composition root).
type StageDeps struct {
	Config   *config.Config
	Sigs     *signatures.Sets
	Fetch    *fetch.Client
	Logger   *slog.Logger
	Resolver scout.Resolver
	Scanner  nmap.Scanner
	Passer   *cve.Passer
	// CIDRs serves the dynamic proxy feed prefixes. Nil (or a zero
	// Fetcher) means static attribution CIDRs only.
	CIDRs *cidrs.Fetcher
}

// StageRunner implements the Runner seam by composing the real
// stages.
type StageRunner struct {
	Deps StageDeps
}

// Run drives one run: stage 1 (passive scout + IP attribution, then the
// gate), stage 2 (lanes A/B/C via errgroup), stage 3 (takeover
// confirmation and the CVE pass). Per-host fail-soft throughout; cancel
// means stop-and-keep.
func (r *StageRunner) Run(ctx context.Context, db *store.DB, domain Domain, runID int64, progress Progress) error {
	deps := r.Deps

	// Stage 1: passive. Enum, archives, DNS sweep, wildcard, mail,
	// RDAP concurrently; then IP attribution; then the gate.
	progress.SetStage(ctx, "scout", 0, 0)
	if err := r.stageScout(ctx, db, domain, runID, progress); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		progress.Logf(ctx, "scout", "error", string(domain), "scout failed", "%v", err)
	}
	progress.SetStage(ctx, "ip", 0, 0)
	if err := r.stageIP(ctx, db, domain, runID, progress); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		progress.Logf(ctx, "ip", "error", string(domain), "attribution failed", "%v", err)
	}

	progress.SetStage(ctx, "gate", 0, 0)
	decisions, err := r.stageGate(ctx, db, domain, progress)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return fmt.Errorf("gate: %w", err)
	}

	// Stage 2: content catch-all baselines, then the active lanes in
	// parallel.
	progress.SetStage(ctx, "catchall", 0, 0)
	decisions, err = r.stageCatchall(ctx, db, domain, runID, progress, decisions)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		progress.Logf(ctx, "catchall", "error", string(domain), "catchall failed", "%v", err)
	}

	progress.SetStage(ctx, "surface", 0, 0)
	if err := r.stageSurface(ctx, db, domain, runID, progress, decisions); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		progress.Logf(ctx, "surface", "error", string(domain), "surface failed", "%v", err)
	}

	// Stage 3: takeover confirmation, then the CVE pass.
	progress.SetStage(ctx, "takeover", 0, 0)
	if err := r.stageTakeover(ctx, db, domain, runID, progress); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		progress.Logf(ctx, "takeover", "error", string(domain), "takeover failed", "%v", err)
	}

	// The cve stage owns its counter: evaluated products out of the
	// merged product inventory.
	if err := r.stageCVE(ctx, db, domain, progress); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		progress.Logf(ctx, "cve", "error", string(domain), "cve pass failed", "%v", err)
	}

	if err := db.TrimLogEvents(ctx, runID, deps.Config.Logs.MaxEventsPerRun); err != nil {
		progress.Logf(ctx, "cve", "warn", "", "log trim failed", "%v", err)
	}
	if err := db.TrimRuns(ctx, deps.Config.Logs.KeepRuns); err != nil {
		progress.Logf(ctx, "cve", "warn", "", "run trim failed", "%v", err)
	}
	return db.CompleteRun(ctx, runID, timeNow())
}

// stageScout runs the passive fan-out: enum, archives, DNS sweep,
// wildcard, mail, RDAP concurrently, all upserting incrementally.
func (r *StageRunner) stageScout(
	ctx context.Context, db *store.DB, domain Domain, runID int64, progress Progress,
) error {
	deps := r.Deps
	target := string(domain)
	group, groupCtx := errgroup.WithContext(ctx)

	var wildcard scout.WildcardBaseline
	var records []scout.SweepRecord
	var enumRecords []scout.HostnameRecord
	var enumProblems []string
	var enumStats []scout.SourceStat
	var archiveRecords []scout.URLRecord
	var archiveProblems []string
	var archiveStats []scout.SourceStat
	var mailResult scout.MailResult
	var rdapResult scout.RDAPResult
	var mu sync.Mutex

	group.Go(func() error {
		baseline, err := scout.DetectWildcard(groupCtx, deps.Resolver, target)
		mu.Lock()
		wildcard = baseline
		mu.Unlock()
		if err != nil {
			progress.Logf(groupCtx, "scout", "warn", target, "wildcard detection failed", "%v", err)
		}
		return nil
	})
	group.Go(func() error {
		sweep, err := scout.SweepTarget(groupCtx, deps.Resolver, target)
		mu.Lock()
		records = sweep
		mu.Unlock()
		return err
	})
	group.Go(func() error {
		pull, err := scout.RunEnum(groupCtx, deps.Fetch.HTTP, target, deps.Config.Scout.ArchiveURLCap, scout.EnumOptions{
			EnumTimeoutSeconds: deps.Config.Scout.EnumTimeoutSeconds,
			Dork: scout.DorkOptions{
				TimeoutSeconds: deps.Config.Scout.DorkTimeoutSeconds,
				PaceDDG:        deps.Config.Scout.DDGPaceSeconds,
				PaceBing:       deps.Config.Scout.BingPaceSeconds,
				PaceBrave:      deps.Config.Scout.BravePaceSeconds,
				PaceMojeek:     deps.Config.Scout.MojeekPaceSeconds,
				PaceYandex:     deps.Config.Scout.YandexPaceSeconds,
				MaxPages:       deps.Config.Scout.DorkMaxPages,
				MaxRequests:    deps.Config.Scout.MaxDorkRequests,
				Engines:        deps.Config.Scout.DorkEngines,
				Dorks:          deps.Config.Scout.Dorks,
			},
		})
		mu.Lock()
		enumRecords = pull.Records
		enumProblems = pull.Problems
		enumStats = pull.Stats
		mu.Unlock()
		return err
	})
	group.Go(func() error {
		merged, err := scout.RunArchives(groupCtx, deps.Fetch.HTTP, target, deps.Config.Scout.ArchiveURLCap,
			scout.ArchiveOptions{
				TimeoutSeconds: deps.Config.Scout.ArchiveTimeoutSeconds,
				Workers:        deps.Config.Scout.ArchiveWorkers,
			})
		mu.Lock()
		archiveRecords = merged.Records
		archiveProblems = merged.Problems
		archiveStats = merged.Stats
		mu.Unlock()
		return err
	})
	group.Go(func() error {
		result, err := scout.RunMail(groupCtx, deps.Resolver, target)
		mu.Lock()
		mailResult = result
		mu.Unlock()
		return err
	})
	group.Go(func() error {
		mu.Lock()
		rdapResult = scout.RunRDAP(groupCtx, deps.Fetch.HTTP, target)
		mu.Unlock()
		return nil
	})
	if err := group.Wait(); err != nil && ctx.Err() == nil {
		progress.Logf(ctx, "scout", "warn", target, "scout partial failure", "%v", err)
	}
	// Archive yield is observable: a silent zero is indistinguishable
	// from a working pull without this line, and a zero queue surfaces
	// only much later as an empty pulse. Failed or degraded sources
	// ride along as named warns - rate limits and blocks stop hiding.
	progress.Logf(ctx, "scout", "info", target, "archive pull done",
		"%d urls, %d subdomains", len(archiveRecords), len(enumRecords))
	for _, problem := range archiveProblems {
		progress.Logf(ctx, "scout", "warn", target, "archive source problem", "%s", problem)
	}
	for _, problem := range enumProblems {
		progress.Logf(ctx, "scout", "warn", target, "enum source problem", "%s", problem)
	}

	now := timeNow()
	// Per-source health lands in its own table before the records: a
	// quiet source becomes a visible empty row, a dying one an error
	// row, and neither depends on anyone reading the run log.
	for _, stat := range enumStats {
		if err := db.UpsertSourceHealth(ctx, store.SourceHealth{
			RunID: runID, Kind: "enum", Source: stat.Source,
			Reported: stat.Count, Status: store.HealthStatus(stat.Count, stat.Error),
			Error: stat.Error,
		}); err != nil {
			return err
		}
	}
	for _, stat := range archiveStats {
		if err := db.UpsertSourceHealth(ctx, store.SourceHealth{
			RunID: runID, Kind: "archive", Source: stat.Source,
			Reported: stat.Count, Status: store.HealthStatus(stat.Count, stat.Error),
			Error: stat.Error,
		}); err != nil {
			return err
		}
	}
	for _, record := range enumRecords {
		if err := db.UpsertSubdomain(ctx, record.Hostname, record.Sources, now, runID); err != nil {
			return err
		}
	}
	for _, record := range records {
		if err := db.UpsertDNS(ctx, record.Owner, record.RType, record.Value, 0); err != nil {
			return err
		}
	}
	for _, record := range archiveRecords {
		if err := db.UpsertURL(ctx, record.URL, record.Sources); err != nil {
			return err
		}
	}
	for _, finding := range mailResult.Findings {
		if err := db.AddMailFinding(ctx, finding.Severity, finding.Detail, finding.Protocol); err != nil {
			return err
		}
	}
	for _, record := range mailResult.Records {
		if err := db.SetMailRecord(ctx, record.Protocol, record.Key, record.Value); err != nil {
			return err
		}
	}
	for key, value := range map[string]string{
		"registrar": rdapResult.Registrar,
		"created":   rdapResult.Created,
		"expires":   rdapResult.Expires,
	} {
		if value != "" {
			if err := db.SetMailRecord(ctx, "rdap", key, value); err != nil {
				return err
			}
		}
	}
	progress.SetStage(ctx, "scout", 0, len(enumRecords))

	// Bounded permutation resolution under the wildcard suppression
	// baseline.
	if wildcard.DeepWildcarded {
		progress.Logf(ctx, "scout", "info", target, "deep wildcard detected",
			"takeover candidacy and permutation stages suppressed")
		return nil
	}
	known := map[string]bool{}
	discovered := make([]string, 0, len(enumRecords))
	for _, record := range enumRecords {
		known[record.Hostname] = true
		discovered = append(discovered, record.Hostname)
	}
	candidates := scout.GenerateCandidates(discovered, target)
	budget := scout.NewQueryBudget(deps.Config.Scout.MaxResolutionQueries)
	// The counter shows the found base plus pending permutations, not a
	// frozen zero that reads as "enum found nothing".
	progress.SetStage(ctx, "scout", len(enumRecords), len(enumRecords)+len(candidates))
	report := scout.ResolveCandidates(ctx, deps.Resolver, candidates, budget, known, target,
		deps.Config.Scout.ResolutionWorkers)
	for _, alive := range report.Alive {
		if err := db.UpsertSubdomain(ctx, alive, []string{"permutation"}, now, runID); err != nil {
			return err
		}
	}
	progress.SetStage(ctx, "scout", len(enumRecords)+len(report.Alive),
		len(enumRecords)+len(candidates))
	progress.Logf(ctx, "scout", "info", target, "permutation resolution done",
		"alive %d, queries %d", len(report.Alive), report.QueriesSpent)
	return nil
}

// stageIP resolves every discovered hostname, attributes unique IPs,
// and expands ASNs.
func (r *StageRunner) stageIP(
	ctx context.Context, db *store.DB, domain Domain, runID int64, progress Progress,
) error {
	deps := r.Deps
	target := string(domain)
	attributor := &ip.Attributor{
		HTTP:            deps.Fetch.HTTP,
		RIPEstatTimeout: secondsToDuration(deps.Config.IP.RipestatTimeoutSeconds),
	}

	hostnames, err := db.UnresolvedHostnames(ctx, deps.Config.IP.MaxUniqueIPs)
	if err != nil {
		return err
	}

	// Resolve every subdomain for real A/AAAA (paced by the same
	// budget semantics: one unit per candidate).
	budget := scout.NewQueryBudget(deps.Config.Scout.MaxResolutionQueries)
	type resolved struct {
		hostname string
		ips      []string
	}
	resolutions := make([]resolved, 0, len(hostnames))
	var mu sync.Mutex
	group, groupCtx := errgroup.WithContext(ctx)
	group.SetLimit(deps.Config.IP.ResolveWorkers)
	for _, hostname := range hostnames {
		group.Go(func() error {
			if !budget.Spend() {
				return nil
			}
			addrs, err := resolveWithRetry(groupCtx, deps.Resolver, hostname,
				deps.Config.Gate.AttributionRetryCount,
				secondsToDuration(deps.Config.Gate.AttributionRetryBackoffSeconds))
			if err != nil || len(addrs) == 0 {
				return nil
			}
			values := make([]string, 0, len(addrs))
			for _, addr := range addrs {
				values = append(values, addr.String())
			}
			mu.Lock()
			resolutions = append(resolutions, resolved{hostname: hostname, ips: values})
			mu.Unlock()
			return nil
		})
	}
	_ = group.Wait()
	for _, item := range resolutions {
		if err := db.SetSubdomainIPs(ctx, item.hostname, item.ips, runID); err != nil {
			return err
		}
	}
	progress.SetStage(ctx, "ip", len(resolutions), len(hostnames))

	// Dedupe unique addresses, cap by config prioritized by subdomain
	// count (simple first-come within the resolved set).
	var unique []string
	for _, item := range resolutions {
		unique = append(unique, ip.DedupeIPs(item.ips)...)
	}
	unique = ip.DedupeIPs(unique)
	if len(unique) > deps.Config.IP.MaxUniqueIPs {
		unique = unique[:deps.Config.IP.MaxUniqueIPs]
	}

	// InternetDB paced walker.
	internetdb := &ip.InternetDBClient{
		HTTP:     deps.Fetch.HTTP,
		Interval: secondsToDuration(deps.Config.InternetDB.RequestsPerSecond),
		Backoff:  secondsToDuration(deps.Config.InternetDB.BackoffSeconds),
	}
	attributed := 0

	for _, addrString := range unique {
		addr, parseErr := netip.ParseAddr(addrString)
		if parseErr != nil {
			continue
		}
		if ip.IsPrivate(addr) {
			progress.Logf(ctx, "ip", "info", addrString, "private range recorded",
				"never probed, no exception")
			continue
		}
		attr, err := attributor.Attribute(ctx, addr)
		if err != nil {
			progress.Logf(ctx, "ip", "warn", addrString, "attribution failed", "%v", err)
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
			Prefix: attr.Prefix, Proxied: attr.Proxied,
			InternetDBPorts: attr.InternetDBPorts,
			InternetDBCPEs:  attr.InternetDBCPEs,
			InternetDBTags:  attr.InternetDBTags,
			Hosting:         hostingLabel(deps.Config.Gate.HostingASNOrgs, attr.ASNName),
		}); err != nil {
			return err
		}
		// The done count covers actually-attributed addresses, not
		// the private and failed skips.
		attributed++
		progress.SetStage(ctx, "ip", attributed, len(unique))
	}

	// ASN expansion: RIPEstat announced prefixes per unique ASN
	// (paced, fail-soft), then the PTR reverse sweep on its own budget
	// filtered to the target suffix.
	var expandedNames []string
	if err := r.expandASNs(ctx, db, domain, progress, &expandedNames); err != nil {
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
	return nil
}

// expandASNs fetches announced prefixes per unique non-proxy ASN and
// runs the PTR reverse sweep over them. Proxy edges never carry lateral
// value: a Cloudflare-class edge serves millions of unrelated domains,
// so its PTR space is noise by construction. An ASN whose only
// attributed IPs are proxy edges skips the RIPEstat fetch and the
// reverse sweep entirely.
func (r *StageRunner) expandASNs(
	ctx context.Context, db *store.DB, domain Domain, progress Progress, expandedNames *[]string,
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
			progress.Logf(ctx, "ip", "info", record.IP,
				"expansion skipped", "AS%d proxy edge, no lateral value", record.ASN)
			continue
		}
		if err := paceCtx(ctx, secondsToDuration(deps.Config.IP.RipestatPaceSeconds)); err != nil {
			return err
		}
		progress.Logf(ctx, "ip", "info", record.IP, "expansion cycle started", "AS%d", record.ASN)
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
			Progress: func(spent int) {
				progress.Logf(ctx, "ip", "info", record.IP,
					"reverse sweep progress", "AS%d: %d/%d queries",
					record.ASN, spent, deps.Config.IP.MaxReverseQueries)
			},
		}
		names, _, _, sweepErr := sweeper.Run(ctx, result.Prefixes)
		if sweepErr != nil && !errors.Is(sweepErr, context.Canceled) {
			progress.Logf(ctx, "ip", "info", record.IP, "reverse sweep disclosed coverage", "%v", sweepErr)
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

// dynamicProxyEntries builds attribution entries from the already-loaded
// dynamic CIDR feeds (stageGate refreshes them at run start). The
// classifier is pure, so lane C rebuilds the same input instead of
// re-classifying proxy-edge IPs as customer.
func dynamicProxyEntries(deps StageDeps) []signatures.AttributionEntry {
	if deps.CIDRs == nil || !deps.Config.Gate.DynamicCIDRs || len(deps.Sigs.CidrSources) == 0 {
		return nil
	}
	var dynamic []signatures.AttributionEntry
	for _, source := range deps.Sigs.CidrSources {
		prefixes := deps.CIDRs.Prefixes(source.Name)
		if len(prefixes) == 0 {
			continue
		}
		dynamic = append(dynamic, signatures.AttributionEntry{
			Name:           "dynamic/" + source.Name,
			IPCIDRs:        prefixes,
			Classification: signatures.ClassificationProxy,
		})
	}
	return dynamic
}

// gateClassifier builds the classifier with the dynamic proxy entries
// merged ahead of the static attribution table.
func (r *StageRunner) gateClassifier() *gate.Classifier {
	deps := r.Deps
	if dynamic := dynamicProxyEntries(deps); len(dynamic) > 0 {
		return gate.NewClassifier(append(dynamic, deps.Sigs.Attribution...))
	}
	return gate.NewClassifier(deps.Sigs.Attribution)
}

// stageGate classifies every discovered hostname and writes the class
// back to the subdomains table.
func (r *StageRunner) stageGate(
	ctx context.Context, db *store.DB, domain Domain, progress Progress,
) ([]gate.Decision, error) {
	deps := r.Deps
	policy := gate.NewPolicy(deps.Config.Gate)

	// Dynamic proxy feeds snapshot at run start: the classifier is
	// pure, so the prefixes are an input, never mid-run mutation. A
	// nil fetcher or a disabled config keeps the static attribution
	// CIDRs alone. Per-source refresh_hours = 0 fetches every run.
	if deps.CIDRs != nil && deps.Config.Gate.DynamicCIDRs && len(deps.Sigs.CidrSources) > 0 {
		for _, note := range deps.CIDRs.Refresh(ctx, deps.Sigs.CidrSources) {
			progress.Logf(ctx, "gate", "warn", "", "dynamic cidr feed", "%s", note)
		}
	}
	classifier := r.gateClassifier()

	// DNS CNAME records and IP records feed the classifier.
	dnsRecords, err := db.ListDNS(ctx, "CNAME", 100000)
	if err != nil {
		return nil, err
	}
	cnameByOwner := map[string][]string{}
	for _, record := range dnsRecords {
		owner := strings.ToLower(record.Owner)
		cnameByOwner[owner] = append(cnameByOwner[owner], record.Value)
	}
	// Hosts whose CNAME target points at an nxdomain-flagged entry get
	// one typed re-resolve: NXDOMAIN downgrades the class to unknown
	// (dangling platform name), and the resolve fact must be fresh,
	// not inherited from an earlier stage's records. The re-resolve
	// query names the matching target, not the first CNAME in the list.
	nxSuffixes := map[string]bool{}
	for i := range deps.Sigs.Attribution {
		entry := &deps.Sigs.Attribution[i]
		if entry.NXDomain && entry.CNAMESuffix != "" {
			nxSuffixes[entry.CNAMESuffix] = true
		}
	}
	resolveTarget := func(targets []string) string {
		for _, target := range targets {
			target = strings.ToLower(strings.TrimSuffix(target, "."))
			for suffix := range nxSuffixes {
				if target == suffix || strings.HasSuffix(target, "."+suffix) {
					return target
				}
			}
		}
		return ""
	}
	nxByOwner := map[string]bool{}
	budget := scout.NewQueryBudget(deps.Config.Scout.MaxResolutionQueries)
	for owner, targets := range cnameByOwner {
		target := resolveTarget(targets)
		if target == "" {
			continue
		}
		if !budget.Spend() {
			break
		}
		resolveCtx, cancel := context.WithTimeout(ctx, dnsQueryTimeout)
		_, resolveErr := deps.Resolver.LookupHost(resolveCtx, target)
		cancel()
		if isTypedNXDomain(resolveErr) {
			nxByOwner[owner] = true
		}
	}
	ipRecords, err := db.ListIPRecords(ctx, "", deps.Config.IP.MaxUniqueIPs)
	if err != nil {
		return nil, err
	}
	ipByAddr := map[string]store.IPRecord{}
	hostingByIP := map[string]string{}
	for _, record := range ipRecords {
		ipByAddr[record.IP] = record
		if record.Hosting != "" {
			hostingByIP[record.IP] = record.Hosting
		}
	}

	subdomains, err := db.ListSubdomains(ctx, "", 100000)
	if err != nil {
		return nil, err
	}
	decisions := make([]gate.Decision, 0, len(subdomains))
	for _, row := range subdomains {
		var addresses []netip.Addr
		for _, ipString := range row.IPs {
			addr, parseErr := netip.ParseAddr(ipString)
			if parseErr == nil {
				addresses = append(addresses, addr)
			}
		}
		decision := classifier.Classify(gate.Input{
			Hostname:      row.Hostname,
			CNAMETargets:  cnameByOwner[strings.ToLower(row.Hostname)],
			IPs:           addresses,
			CNAMENXDomain: nxByOwner[strings.ToLower(row.Hostname)],
		})
		decision = policy.Apply(decision)
		// Hosting label: appended metadata after the deciding signal,
		// from any labeled IP the host resolves to. Class and signal
		// precedence untouched.
		signal := decision.Signal
		for _, addr := range addresses {
			if label, ok := hostingByIP[addr.String()]; ok {
				signal += "; hosting: " + label
				break
			}
		}
		if err := db.SetSubdomainGate(ctx, row.Hostname, string(decision.Class), signal); err != nil {
			return nil, err
		}
		note := ""
		if decision.Wildcard {
			note = " (wildcard pattern: recorded, never probed)"
		}
		progress.Logf(ctx, "gate", "info", row.Hostname, "classified",
			"class %s, signal %s, action %s%s",
			decision.Class, decision.Signal, decision.Action, note)
		decisions = append(decisions, decision)
	}
	progress.SetStage(ctx, "gate", len(subdomains), len(subdomains))
	return decisions, nil
}

// stageCatchall computes per-zone content baselines and demotes
// hall-of-mirror hosts to the catchall class, keeping one
// representative per zone fully crawlable so the wildcard app enters
// the normal inventory. Fail-soft: an error leaves the decisions
// untouched and the run continues.
//
// Takeover invariant: this stage only rewrites gate_class and
// gate_signal on subdomain rows. stageTakeover builds its candidates
// from CNAME records alone and never reads the class, so takeover
// candidacy is structurally unaffected by demotion.
func (r *StageRunner) stageCatchall(
	ctx context.Context, db *store.DB, domain Domain, runID int64,
	progress Progress, decisions []gate.Decision,
) ([]gate.Decision, error) {
	deps := r.Deps
	cfg := deps.Config.Catchall
	target := string(domain)

	apex, err := surface.ApexDomain(target)
	if err != nil {
		return decisions, fmt.Errorf("catchall apex: %w", err)
	}
	dormant, err := db.DormantHostnames(ctx, 100000)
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
		if decisions[i].Class == gate.ClassCustomer {
			customerHosts = append(customerHosts, hostname)
		}
	}
	if len(aliveHosts) == 0 {
		progress.SetStage(ctx, "catchall", 0, 0)
		return decisions, nil
	}

	zones := catchall.ZoneCandidates(aliveHosts, apex)
	progress.SetStage(ctx, "catchall", 0, len(zones))

	// Pass 1: baseline every candidate zone and record its verdict.
	// The row lands before matching so a cancel keeps the evidence.
	baselines := make(map[string]catchall.Baseline, len(zones))
	for _, zone := range zones {
		if ctx.Err() != nil {
			return decisions, ctx.Err()
		}
		baseline, baselineErr := baseliner.BaselineZone(ctx, zone)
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
		if baseline.Exists {
			progress.Logf(ctx, "catchall", "info", zone, "zone baselined",
				"tuple %d/%d bytes, probes %d, wall %d",
				baseline.Tuple.Status, baseline.Tuple.Length,
				baseline.ProbesTotal, baseline.ProbesWall)
		} else {
			progress.Logf(ctx, "catchall", "info", zone, "no baseline",
				"reason %s, probes %d, wall %d",
				baseline.Reason, baseline.ProbesTotal, baseline.ProbesWall)
		}
	}

	// Pass 2: match customer hosts against their nearest zone WITH a
	// baseline. A zone without a baseline falls through to the next
	// enclosing baselined zone, never to nothing. Zones iterate in
	// sorted order for deterministic logging.
	baselinedZones := make([]string, 0, len(baselines))
	for zone := range baselines {
		baselinedZones = append(baselinedZones, zone)
	}
	slices.Sort(baselinedZones)

	done := 0
	for _, zone := range baselinedZones {
		if ctx.Err() != nil {
			return decisions, ctx.Err()
		}
		baseline := baselines[zone]
		matched, matchErr := baseliner.ZoneMatches(ctx, zone, baseline, hostsUnderZone(zone, customerHosts))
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
			decision.Action = gate.ActionRecord
			decision.Signal = fmt.Sprintf("catchall %s baseline match", zone)
			if err := db.SetSubdomainGate(ctx, host, string(gate.ClassCatchAll), decision.Signal); err != nil {
				return decisions, err
			}
		}

		done++
		progress.SetStage(ctx, "catchall", done, len(baselinedZones))
	}
	return decisions, nil
}

// hostsUnderZone returns the hosts whose zone is zone by suffix,
// equality included: the host's own nearest enclosing candidate. The
// caller has already routed hosts past zones without baselines.
// Hosts and zones are lowercase.
func hostsUnderZone(zone string, hosts []string) []string {
	var under []string
	for _, host := range hosts {
		if host == zone || strings.HasSuffix(host, "."+zone) {
			under = append(under, host)
		}
	}
	return under
}

// stageSurface drives lanes A and B: the gate-filtered crawl with
// bundle mining, and the pulse over archived URLs.
func (r *StageRunner) stageSurface(
	ctx context.Context, db *store.DB, domain Domain, runID int64,
	progress Progress, decisions []gate.Decision,
) error {
	deps := r.Deps
	target := string(domain)
	apex, err := surface.ApexDomain(target)
	if err != nil {
		return err
	}
	miner := &recordingMiner{
		db: db, ctx: ctx, apex: apex, sigs: deps.Sigs, cfg: deps.Config,
		runID: runID, progress: progress,
	}

	// Lane A: crawl every crawlable host fully.
	crawler := surface.NewCrawler(deps.Fetch, deps.Sigs, surface.Limits{
		MaxDepth:           deps.Config.Surface.CrawlMaxDepth,
		MaxPagesPerHost:    deps.Config.Surface.MaxPagesPerHost,
		MaxLinksPerPage:    deps.Config.Surface.MaxLinksPerPage,
		MaxFormsPerPage:    deps.Config.Surface.MaxFormsPerPage,
		MaxBundles:         deps.Config.Surface.MaxBundlesPerHost,
		MaxSitemaps:        deps.Config.Surface.MaxSitemapsPerHost,
		MaxChunksPerBundle: deps.Config.Surface.MaxChunksPerBundle,
		MaxTechLabels:      deps.Config.Surface.MaxTechLabelsPerPage,
		MaxDocPaths:        deps.Config.Surface.MaxPagesPerHost,
		MaxSecrets:         deps.Config.Surface.MaxSecretsPerSource,
		MaxCustomFields:    deps.Config.Surface.MaxCustomFields,
		MaxAssetVersions:   deps.Config.Surface.MaxAssetVersionsPerSource,
		BundleBodyMaxBytes: deps.Config.Fetch.BundleBodyMaxBytes,
		RatePerSecond:      deps.Config.Surface.MaxRequestsPerSecond,
		Burst:              deps.Config.Surface.Burst,
		Jitter:             deps.Config.Surface.CrawlJitter,
	}, miner, deps.Logger, deps.Config.Surface.MaxMapFetchesPerRun)
	crawler.OnStats = func(ctx context.Context, stats surface.CrawlStats) {
		progress.Logf(ctx, "surface", "info", stats.Host, "crawl stats",
			"pages %d, bundles %d, elapsed %s",
			stats.Pages, stats.Bundles, stats.Elapsed)
	}

	group, groupCtx := errgroup.WithContext(ctx)
	group.SetLimit(deps.Config.Surface.CrawlLanes)
	crawlHosts := splitGateHosts(decisions)
	// Dormant hosts (typed DNS absence observed on a previous crawl or
	// this run's attribution) never re-crawl: dead is not broken.
	dormant, err := db.DormantHostnames(ctx, 100000)
	if err != nil {
		return err
	}
	crawlHosts = dropDormant(crawlHosts, dormant)
	miner.hostsTotal = int64(len(crawlHosts))
	progress.SetStage(ctx, "surface", 0, int(miner.hostsTotal))
	for _, host := range crawlHosts {
		if err := groupCtx.Err(); err != nil {
			break
		}
		group.Go(func() error {
			if crawlErr := crawler.Crawl(groupCtx, host, "https://"+host+"/"); crawlErr != nil && groupCtx.Err() == nil {
				progress.Logf(groupCtx, "surface", "warn", host, "crawl failed", "%v", crawlErr)
			}
			done := miner.hostsDone.Add(1)
			progress.SetStage(ctx, "surface", int(done), int(miner.hostsTotal))
			if done%25 == 0 || done == miner.hostsTotal {
				progress.Logf(ctx, "surface", "info", host, "crawl progress",
					"%d/%d hosts, %d pages", done, miner.hostsTotal, miner.pagesDone.Load())
			}
			return nil
		})
	}
	_ = group.Wait()

	// Lane B: pulse over archived URLs (customer/proxy scoped).
	urls, err := db.ListURLs(ctx, deps.Config.Surface.PulseURLsCap)
	if err != nil {
		return err
	}
	var pulseURLs []string
	for _, row := range urls {
		host := hostOfURL(row.URL)
		class := classOfHost(host, decisions)
		if class == gate.ClassCustomer || class == gate.ClassProxy {
			pulseURLs = append(pulseURLs, row.URL)
		}
	}
	// The crawl has finished by this point, so the counter repurposes
	// for the pulse lane: surface reports urls out of the same pair.
	pulseDone := atomic.Int64{}
	progress.SetStage(ctx, "surface", 0, len(pulseURLs))
	progress.Logf(ctx, "surface", "info", target, "pulse started",
		"%d archived urls queued", len(pulseURLs))
	checker := &surface.PulseChecker{
		Client: deps.Fetch,
		Limiter: surface.NewThrottle(
			deps.Config.Surface.PulseRequestsPerSecond, deps.Config.Surface.Burst,
			deps.Config.Surface.PulseJitter),
		Workers: deps.Config.Surface.PulseMaxWorkers,
		Logger:  deps.Logger,
		OnResult: func(result surface.PulseResult) {
			done := pulseDone.Add(1)
			progress.SetStage(ctx, "surface", int(done), len(pulseURLs))
			if done%100 == 0 || done == int64(len(pulseURLs)) {
				progress.Logf(ctx, "surface", "info", target, "pulse progress",
					"%d/%d urls", done, len(pulseURLs))
			}
		},
	}
	pulseResults, err := checker.Run(ctx, pulseURLs)
	if err != nil && ctx.Err() == nil {
		progress.Logf(ctx, "surface", "warn", target, "pulse partial failure", "%v", err)
	}
	for _, result := range pulseResults {
		if err := db.UpsertPulseResult(ctx, store.PulseResult{
			URL: result.URL, Classification: result.Classification,
			StatusCode: result.StatusCode, Title: result.Title, FinalURL: result.FinalURL,
		}, timeNow()); err != nil {
			return err
		}
	}

	// Lane C: nmap on classified customer-owned IPs.
	ipRecords, err := db.ListIPRecords(ctx, "", deps.Config.IP.MaxUniqueIPs)
	if err != nil {
		return err
	}
	if deps.Config.Nmap.Enabled {
		lane := &nmap.Lane{
			Scanner:    deps.Scanner,
			ExtraPorts: deps.Config.Nmap.ExtraPorts,
			MaxIPs:     deps.Config.Nmap.MaxIPsPerRun,
			Enabled:    true,
		}
		classifier := r.gateClassifier()
		// IPs that host more customer/proxy subdomains rank higher in
		// the eligibility queue: the weight comes from the gate
		// decisions joined with each hostname's resolved addresses.
		subdomains, err := db.ListSubdomains(ctx, "", 100000)
		if err != nil {
			return err
		}
		ipsByHost := map[string][]string{}
		for _, row := range subdomains {
			ipsByHost[strings.ToLower(row.Hostname)] = row.IPs
		}
		subdomainWeight := map[string]int{}
		for _, decision := range decisions {
			if decision.Class != gate.ClassCustomer && decision.Class != gate.ClassProxy {
				continue
			}
			for _, ipString := range ipsByHost[strings.ToLower(decision.Hostname)] {
				subdomainWeight[ipString]++
			}
		}
		var candidates []nmap.IPCandidate
		for _, record := range ipRecords {
			class := "customer"
			if addr, parseErr := netip.ParseAddr(record.IP); parseErr == nil {
				decision := classifier.Classify(gate.Input{
					Hostname: record.IP, IPs: []netip.Addr{addr},
				})
				class = string(decision.Class)
			}
			candidates = append(candidates, nmap.IPCandidate{
				IP:             record.IP,
				Class:          class,
				Proxied:        record.Proxied,
				Private:        isPrivateString(record.IP),
				SubdomainCount: subdomainWeight[record.IP],
			})
		}
		eligible := nmap.EligibleIPs(candidates, deps.Config.Nmap.MaxIPsPerRun)
		// Lane C announces itself: a healthy scan is otherwise
		// invisible between the pulse and the run's tail stages.
		progress.Logf(ctx, "surface", "info", target, "lane C started",
			"%d of %d IPs eligible, enabled %t", len(eligible), len(ipRecords), deps.Config.Nmap.Enabled)
		started := timeNow()
		portRecords, notes, err := lane.Run(ctx, candidates)
		progress.Logf(ctx, "surface", "info", target, "lane C done",
			"%d port records, elapsed %s", len(portRecords), timeNow().Sub(started))
		for _, note := range notes {
			progress.Logf(ctx, "surface", "warn", "", "lane C note", "%s", note)
		}
		if err != nil && ctx.Err() == nil {
			progress.Logf(ctx, "surface", "warn", target, "lane C failed", "%v", err)
		}
		for _, record := range portRecords {
			if err := db.UpsertPort(ctx, store.Port{
				IP: record.IP, Port: record.Port, Proto: record.Proto,
				State: record.State, Service: record.Service,
				Product: record.Product, Version: record.Version,
				Hostnames: record.Hostnames,
			}); err != nil {
				return err
			}
		}
	}
	return nil
}

// recordingMiner implements surface.Miner by writing store rows and
// running the mining passes over bundle bodies.
type recordingMiner struct {
	db    *store.DB
	ctx   context.Context
	apex  string
	sigs  *signatures.Sets
	cfg   *config.Config
	runID int64

	progress   Progress
	hostsDone  atomic.Int64
	pagesDone  atomic.Int64
	hostsTotal int64
}

func (m *recordingMiner) Page(_ context.Context, page store.Page, harvested surface.Harvested) {
	if err := m.db.UpsertPage(m.ctx, page, m.runID); err != nil {
		return
	}
	// A typed NXDOMAIN on a crawl fetch is DNS absence, not a page
	// error: recorded as a dormant marker on the subdomain row so
	// resumption and triage read the host as dead, not broken.
	if page.Error != "" && isNXDomainErrorText(page.Error) {
		_ = m.db.MarkSubdomainDormant(m.ctx, page.Hostname)
	}
	m.pagesDone.Add(1)
	for _, form := range harvested.Forms {
		_ = m.db.UpsertForm(m.ctx, page.URL, form.Action, form.Method, form.Enctype, form.Fields)
	}
	// Cross-host redirect intel: the fetch layer refuses to follow, the
	// target lands in the error string, and the structured fact is
	// extracted here into a dns row (owner = page host, rtype
	// redirect, value = target).
	if target, ok := surface.CrossHostRedirectTarget(page.Error); ok {
		_ = m.db.UpsertDNS(m.ctx, hostOfURL(page.URL), "redirect", target, 0)
	}
}

func (m *recordingMiner) Bundle(
	_ context.Context, bundleURL, bundleHost string, body []byte, status int, fetchErr string,
) {
	bundler := ""
	if body != nil {
		bundler = surface.DetectBundler(body)
	}
	if err := m.db.UpsertBundle(m.ctx, store.Bundle{
		URL: bundleURL, BundleHost: bundleHost, StatusCode: status,
		Bundler: bundler, Error: fetchErr,
	}, m.runID); err != nil {
		return
	}
	if body == nil {
		return
	}
	if !surface.InScope("https://"+bundleHost, m.apex) {
		// Off-apex bundle: recorded as inventory, never mined for
		// endpoints, secrets, or dependencies.
		return
	}
	inScope := func(endpoint string) bool {
		return surface.InScope(endpoint, m.apex)
	}
	for _, hit := range surface.ExtractEndpoints(body, m.sigs, m.cfg.Surface.MaxEndpointsPerSource, inScope) {
		_ = m.db.UpsertEndpoint(m.ctx, hit.Endpoint, bundleURL, hit.InScope, m.runID)
	}
	for _, hit := range surface.FindSecrets(body, m.sigs, m.cfg.Surface.MaxSecretsPerSource) {
		_ = m.db.UpsertSecret(m.ctx, hit.Label, hit.Preview, bundleURL, hit.Confidence, m.runID)
	}
	for _, dep := range surface.ExtractDeps(body, 200) {
		_ = m.db.UpsertBundleDep(m.ctx, dep.Package, dep.Version, bundleURL, bundleHost,
			bundleDepProvenance(dep.Source))
	}
	for _, route := range surface.ExtractRoutes(body, bundler, 100) {
		_ = m.db.UpsertRoute(m.ctx, route.Route, route.Params, bundleURL, route.Framework)
	}
	// Client-rendered form reconstruction: forms the browser builds
	// from JS are invisible to HTML harvest. The lead carries the
	// bundle URL as page_url so triage reads it as reconstructed, not
	// server-rendered.
	for _, lead := range surface.ExtractFormLeads(body, m.cfg.Surface.MaxFormsPerPage) {
		_ = m.db.UpsertForm(m.ctx, bundleURL, lead.Action, lead.Method, "", lead.Fields)
	}
	for _, hit := range surface.FindResources(body) {
		_ = m.db.UpsertCustomField(m.ctx, hit.Label, hit.Value, "resource", bundleURL)
	}
	for _, hit := range surface.ExtractAssetVersions(body, m.sigs, m.cfg.Surface.MaxAssetVersionsPerSource) {
		_ = m.db.UpsertTechVersion(m.ctx, store.TechVersion{
			Product: hit.Product, Version: hit.Version,
			Source: surface.TechVersionSourceAssetURL, SourceURL: bundleURL,
		})
	}
	if surface.IsServiceWorkerName(bundleURL) {
		for _, hit := range surface.ExtractServiceWorkerCaches(body) {
			_ = m.db.UpsertCustomField(m.ctx, hit.Label, hit.Value, "service-worker", bundleURL)
		}
	}
}

// Bundle dep provenance values stored in the bundle_deps table.
const (
	bundleDepProvenancePath   = "bundle_path"
	bundleDepProvenanceBanner = "bundle_banner"
)

// bundleDepProvenance maps the extractor's dep source to the stored
// provenance value.
func bundleDepProvenance(source string) string {
	if source == surface.DepSourcePath {
		return bundleDepProvenancePath
	}
	return bundleDepProvenanceBanner
}

func (m *recordingMiner) SourceMap(_ context.Context, record store.SourceMap) {
	_ = m.db.UpsertSourceMap(m.ctx, record)
}

func (m *recordingMiner) Doc(_ context.Context, record store.Doc) {
	_ = m.db.UpsertDoc(m.ctx, record.Hostname, record.URL, record.DocType, record.StatusCode)
}

func (m *recordingMiner) TechVersion(_ context.Context, record store.TechVersion) {
	_ = m.db.UpsertTechVersion(m.ctx, record)
}

// stageTakeover confirms candidates from the scout CNAME stage.
func (r *StageRunner) stageTakeover(
	ctx context.Context, db *store.DB, domain Domain, runID int64, progress Progress,
) error {
	deps := r.Deps
	subdomains, err := db.ListSubdomains(ctx, "", deps.Config.Scout.TakeoverMaxSubdomains)
	if err != nil {
		return err
	}
	dnsRecords, err := db.ListDNS(ctx, "CNAME", 100000)
	if err != nil {
		return err
	}
	cnameByOwner := map[string]string{}
	for _, record := range dnsRecords {
		cnameByOwner[strings.ToLower(record.Owner)] = record.Value
	}

	confirmer := &takeover.Confirmer{Client: deps.Fetch, Sets: deps.Sigs}
	var candidates []takeover.Candidate
	for _, row := range subdomains {
		target_, exists := cnameByOwner[strings.ToLower(row.Hostname)]
		if !exists {
			continue
		}
		candidates = append(candidates, takeover.Candidate{
			Hostname: row.Hostname, CNAMETarget: target_,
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
		candidates[i].NXDomain = isTypedNXDomain(resolveErr)
	}
	progress.SetStage(ctx, "takeover", 0, len(candidates))
	results, err := confirmer.Run(ctx, candidates)
	if err != nil && ctx.Err() == nil {
		return err
	}
	progress.SetStage(ctx, "takeover", len(results), len(candidates))
	for _, result := range results {
		if err := db.UpsertTakeover(ctx, store.Takeover{
			Hostname: result.Hostname, CNAMETarget: result.CNAMETarget,
			Service: result.Service, Viability: result.Viability,
			Confirmed: result.Confirmed, Evidence: result.Evidence,
		}, runID); err != nil {
			return err
		}
		if result.Confirmed {
			progress.Logf(ctx, "takeover", "warn", result.Hostname, "takeover confirmed",
				"service %s, evidence %q", result.Service, result.Evidence)
		}
	}
	return nil
}

// stageCVE runs the end-of-run vulnerability pass.
func (r *StageRunner) stageCVE(ctx context.Context, db *store.DB, domain Domain, progress Progress) error {
	deps := r.Deps
	target := string(domain)

	var inputs []cve.ProductInput
	seenVersions := map[string]bool{}
	seenProducts := map[string]bool{}
	// Decomposed tech_versions inventory: the primary CVE input, built
	// by the crawl's tech regex, custom field, and asset URL evidence.
	techVersions, err := db.ListTechVersions(ctx, "", 100000)
	if err != nil {
		return err
	}
	for _, record := range techVersions {
		key := record.Product + "\x00" + record.Version
		if seenVersions[key] {
			continue
		}
		seenVersions[key] = true
		inputs = append(inputs, cve.ProductInput{
			Product: record.Product, Version: record.Version, Source: "tech_version",
		})
		seenProducts[record.Product] = true
	}
	// Truncation is visible: the pass caps by pinned-first priority, so
	// the warn names the inventory size against the cap before the walk.
	if len(seenProducts) > deps.Config.CVE.MaxProductsPerPass {
		progress.Logf(ctx, "cve", "warn", target, "cve inventory truncated",
			"%d products > cap %d", len(seenProducts), deps.Config.CVE.MaxProductsPerPass)
	}
	// Bundle dependency inventory. License-banner captures name
	// products ("jQuery Zoom"), not npm packages, so only path-marker
	// deps carry npm identity into CVE matching.
	deps_, err := db.ListBundleDeps(ctx, 500)
	if err != nil {
		return err
	}
	for _, dep := range deps_ {
		if dep.Provenance != bundleDepProvenancePath {
			continue
		}
		if dep.PinnedVersion == "" {
			continue
		}
		inputs = append(inputs, cve.ProductInput{
			Product: dep.Package, Version: dep.PinnedVersion, Source: "bundle_dep",
		})
	}
	// InternetDB CPEs.
	ipRecords, err := db.ListIPRecords(ctx, "", deps.Config.IP.MaxUniqueIPs)
	if err != nil {
		return err
	}
	for _, record := range ipRecords {
		for _, cpe := range record.InternetDBCPEs {
			inputs = append(inputs, cve.ProductInput{
				Product: cpe, Source: "internetdb_cpe",
			})
		}
	}

	passer := deps.Passer
	memo := dbMemo{db: db}
	// CVE progress runs through the single counter: evaluated products
	// out of the product total. The totals are known before the pass
	// starts, so the display is honest from the first poll.
	progress.SetStage(ctx, "cve", 0, len(inputs))
	findings, err := passer.Run(ctx, inputs, memo,
		deps.Config.CVE.MaxProductsPerPass, deps.Config.CVE.ResultCap,
		func(product string, index, total int) {
			progress.SetStage(ctx, "cve", index, total)
			if index%5 == 0 || index == total {
				progress.Logf(ctx, "cve", "info", target, "cve progress",
					"%d/%d products", index, total)
			}
		})
	if err != nil && ctx.Err() == nil {
		return err
	}
	for _, finding := range findings {
		if err := db.UpsertCVE(ctx, store.CVE{
			ID: finding.ID, Sources: finding.Sources, Published: finding.Published,
			CVSS: finding.CVSS, KEV: finding.KEV, EPSS: finding.EPSS,
			NPMSScore: finding.NPMSScore, Description: finding.Description,
			MatchedPackages: finding.MatchedPackages,
		}); err != nil {
			return err
		}
	}
	progress.Logf(ctx, "cve", "info", target, "cve pass done", "%d findings", len(findings))
	return nil
}

// dbMemo adapts the store's cve_memo table to the cve.MemoStore
// interface.
type dbMemo struct {
	db *store.DB
}

func (m dbMemo) Get(ctx context.Context, product, queryKey string) (string, error) {
	return m.db.GetCVEMemo(ctx, product, queryKey)
}

func (m dbMemo) Put(ctx context.Context, product, queryKey, resultJSON string, fetchedAt time.Time) error {
	return m.db.PutCVEMemo(ctx, product, queryKey, resultJSON, fetchedAt)
}

func splitGateHosts(decisions []gate.Decision) (full []string) {
	seenFull := map[string]bool{}
	for _, decision := range decisions {
		switch decision.Action {
		case gate.ActionFull:
			if !seenFull[decision.Hostname] {
				seenFull[decision.Hostname] = true
				full = append(full, decision.Hostname)
			}
		case gate.ActionRecord, gate.ActionNothing:
			// recorded only
		}
	}
	return full
}

func classOfHost(host string, decisions []gate.Decision) gate.Class {
	for _, decision := range decisions {
		if strings.EqualFold(decision.Hostname, host) {
			return decision.Class
		}
	}
	return gate.ClassUnknown
}

// dropDormant filters hostnames carrying the dormant marker.
func dropDormant(hosts []string, dormant map[string]bool) []string {
	if len(dormant) == 0 {
		return hosts
	}
	kept := hosts[:0]
	for _, host := range hosts {
		if !dormant[strings.ToLower(host)] {
			kept = append(kept, host)
		}
	}
	return kept
}

// hostOfURL extracts the hostname from a raw URL, empty on failure.
func hostOfURL(raw string) string {
	parsed, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return parsed.Hostname()
}

func isPrivateString(ipString string) bool {
	addr, err := netip.ParseAddr(ipString)
	if err != nil {
		return false
	}
	return ip.IsPrivate(addr)
}
