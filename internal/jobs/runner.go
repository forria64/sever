package jobs

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/forria64/sever/internal/catchall"
	"github.com/forria64/sever/internal/cidrs"
	"github.com/forria64/sever/internal/config"
	"github.com/forria64/sever/internal/cve"
	"github.com/forria64/sever/internal/fetch"
	"github.com/forria64/sever/internal/gate"
	"github.com/forria64/sever/internal/ip"
	"github.com/forria64/sever/internal/nmap"
	"github.com/forria64/sever/internal/render"
	"github.com/forria64/sever/internal/scope"
	"github.com/forria64/sever/internal/scout"
	"github.com/forria64/sever/internal/signatures"
	"github.com/forria64/sever/internal/store"
	"github.com/forria64/sever/internal/surface"
	"github.com/forria64/sever/internal/takeover"
)

// maxListRows is the effectively-unbounded read cap for list queries a
// stage consumes in full (subdomains, DNS, dormant names, tech
// versions): the storage config caps section reads for the tool layer,
// not the pipeline's own working sets.
const maxListRows = 100000

// formatSortedCounts renders a count map with sorted keys so summary
// event details stay deterministic.
func formatSortedCounts(counts map[string]int) string {
	keys := make([]string, 0, len(counts))
	for key := range counts {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	parts := make([]string, 0, len(keys))
	for _, key := range keys {
		parts = append(parts, fmt.Sprintf("%s=%d", key, counts[key]))
	}
	return strings.Join(parts, ", ")
}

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
	Resolver scout.Resolver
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

// Run drives one run: scout (passive enum, archives, DNS, mail, RDAP,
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
	matcher, err := r.resolveScope(ctx, db, string(domain), runID, scopeIncludes, scopeExclude, progress)
	if err != nil {
		return fmt.Errorf("scope: %w", err)
	}
	if err := r.seedScopeHosts(ctx, db, matcher, domain, runID, progress); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		progress.Logf(ctx, "scout", "warn", string(domain), "scope seed failed", "%v", err)
	}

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
	policy := gate.NewPolicy(deps.Config.Gate, matcher)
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
	specErr := r.stageSpec(ctx, db, domain, runID, progress, decisions, matcher)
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
	enumErr := r.stageEnum(ctx, db, domain, runID, progress, decisions, matcher)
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
	if err := r.stagePulse(ctx, db, domain, runID, progress, decisions, crawlFailed); err != nil {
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
	if err := r.stageCVE(ctx, db, domain, progress); err != nil {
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
	ctx context.Context, db *store.DB, target string, runID int64,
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
		progress.Logf(ctx, "scout", "info", target, "scope accepted",
			"%d includes, %d excludes", includes, excludes)
		return matcher, nil
	}
	stored, err := db.ListScope(ctx, "", maxListRows)
	if err != nil {
		return scope.Matcher{}, err
	}
	if len(stored) == 0 {
		return scope.Parse(nil, nil, apex)
	}
	includes := make([]string, 0, len(stored))
	excludes := make([]string, 0, len(stored))
	for _, row := range stored {
		if row.Mode == string(scope.ModeExclude) {
			excludes = append(excludes, row.Entry)
			continue
		}
		includes = append(includes, row.Entry)
	}
	matcher, err := scope.Parse(includes, excludes, apex)
	if err != nil {
		return scope.Matcher{}, fmt.Errorf("stored scope: %w", err)
	}
	progress.Logf(ctx, "scout", "info", target, "scope resumed",
		"%d stored entries", len(stored))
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

// stageScout runs the passive fan-out: enum, archives, DNS sweep,
// wildcard, mail, RDAP concurrently, all upserting incrementally.
func (r *StageRunner) stageScout(
	ctx context.Context, db *store.DB, domain Domain, runID int64, progress Progress,
) error {
	deps := r.Deps
	target := string(domain)
	// Plain group, not WithContext: scout is fail-soft per source. A
	// single failing source must never cancel the sibling fan-out mid-
	// flight; each source logs its own problems and the merged wait
	// error is only a summary line.
	var group errgroup.Group

	var wildcard scout.WildcardBaseline
	var records []scout.SweepRecord
	var sweepErr error
	var enumRecords []scout.HostnameRecord
	var enumProblems []string
	var enumStats []scout.SourceStat
	var archiveRecords []scout.URLRecord
	var archiveProblems []string
	var archiveStats []scout.SourceStat
	var mailResult scout.MailResult
	var mailErr error
	var rdapResult scout.RDAPResult
	var mu sync.Mutex

	group.Go(func() error {
		baseline, err := scout.DetectWildcard(ctx, deps.Resolver, target)
		mu.Lock()
		wildcard = baseline
		mu.Unlock()
		if err != nil {
			progress.Logf(ctx, "scout", "warn", target, "wildcard detection failed", "%v", err)
		}
		return nil
	})
	group.Go(func() error {
		sweep, err := scout.SweepTarget(ctx, deps.Resolver, target)
		mu.Lock()
		records = sweep
		sweepErr = err
		mu.Unlock()
		return err
	})
	group.Go(func() error {
		pull, err := scout.RunEnum(ctx, deps.Fetch.HTTP, target, deps.Config.Scout.ArchiveURLCap, scout.EnumOptions{
			EnumTimeoutSeconds: deps.Config.Scout.EnumTimeoutSeconds,
			Dork: scout.DorkOptions{
				TimeoutSeconds: deps.Config.Scout.DorkTimeoutSeconds,
				PaceDDG:        deps.Config.Scout.DDGPaceSeconds,
				PaceBing:       deps.Config.Scout.BingPaceSeconds,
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
		merged, err := scout.RunArchives(ctx, deps.Fetch.HTTP, target, deps.Config.Scout.ArchiveURLCap,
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
		result, err := scout.RunMail(ctx, deps.Resolver, target)
		mu.Lock()
		mailResult = result
		mailErr = err
		mu.Unlock()
		return err
	})
	group.Go(func() error {
		mu.Lock()
		rdapResult = scout.RunRDAP(ctx, deps.Fetch.HTTP, target)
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
	// Archive URLs carry hosts the enum sources may have never
	// reported. The host part is target-scoped by the archive merge,
	// but the loop does not trust that silently: InScope re-checks the
	// suffix before the hostname enters the subdomain table. A dedup
	// map keeps 10k archive rows pointing at 30 hosts from re-upserting
	// the same name; UpsertSubdomain merges sources either way.
	archiveHosts := map[string]bool{}
	for _, record := range archiveRecords {
		host := hostOfURL(record.URL)
		if host == "" || archiveHosts[host] {
			continue
		}
		archiveHosts[host] = true
		if !surface.InScope("https://"+host+"/", apexFor(target)) {
			continue
		}
		source := "archive-host"
		if len(record.Sources) > 0 && record.Sources[0] != "" {
			source = record.Sources[0] + "-host"
		}
		if err := db.UpsertSubdomain(ctx, host, []string{source}, now, runID); err != nil {
			return err
		}
	}
	// A failed or partial mail collection must not clear the previous
	// findings or records: only a clean collection with a clean MX sweep
	// replaces the current-state sets.
	if mailFindingsClean(mailErr, mailResult, sweepErr) {
		findings := make([]store.MailFinding, 0, len(mailResult.Findings))
		for _, finding := range mailResult.Findings {
			findings = append(findings, store.MailFinding{
				Severity: finding.Severity, Detail: finding.Detail, Protocol: finding.Protocol,
			})
		}
		if err := db.ReplaceMailFindings(ctx, findings, runID); err != nil {
			return err
		}
		if err := db.ReplaceMailRecords(ctx,
			mailReplacementRecords(mailResult, records, deps.Sigs), runID); err != nil {
			return err
		}
	} else {
		progress.Logf(ctx, "scout", "warn", target,
			"mail posture collection incomplete",
			"findings and records not replaced: %s",
			mailReplacementSkipReason(mailErr, mailResult, sweepErr))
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
	scoutDone := func() {
		progress.Logf(ctx, "scout", "info", target, "scout done",
			"%d subdomains, %d urls, %d dns records",
			len(enumRecords), len(archiveRecords), len(records))
	}
	if wildcard.DeepWildcarded {
		progress.Logf(ctx, "scout", "info", target, "deep wildcard detected",
			"takeover candidacy and permutation stages suppressed")
		scoutDone()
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
	scoutDone()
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
		status   string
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
			status := resolutionStatus(err, addrs)
			if status != "resolves" {
				mu.Lock()
				resolutions = append(resolutions, resolved{hostname: hostname, status: status})
				mu.Unlock()
				return nil
			}
			values := make([]string, 0, len(addrs))
			for _, addr := range addrs {
				values = append(values, addr.String())
			}
			mu.Lock()
			resolutions = append(resolutions, resolved{hostname: hostname, ips: values, status: status})
			mu.Unlock()
			return nil
		})
	}
	_ = group.Wait()
	resolvedCount := 0
	for _, item := range resolutions {
		if err := db.SetSubdomainResolution(ctx, item.hostname, item.status); err != nil {
			return err
		}
		if len(item.ips) > 0 {
			if err := db.SetSubdomainIPs(ctx, item.hostname, item.ips, runID); err != nil {
				return err
			}
			resolvedCount++
			continue
		}
		if item.status == "nxdomain" {
			if err := db.MarkSubdomainDormant(ctx, item.hostname); err != nil {
				return err
			}
		}
	}
	progress.SetStage(ctx, "ip", resolvedCount, len(hostnames))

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
	privateCount := 0
	failedCount := 0

	for _, addrString := range unique {
		addr, parseErr := netip.ParseAddr(addrString)
		if parseErr != nil {
			failedCount++
			continue
		}
		if ip.IsPrivate(addr) {
			privateCount++
			progress.Logf(ctx, "ip", "info", addrString, "private range recorded",
				"never probed, no exception")
			continue
		}
		attr, err := attributor.Attribute(ctx, addr)
		if err != nil {
			failedCount++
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
			Prefix: attr.Prefix, Country: attr.Country, Proxied: attr.Proxied,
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
// back to the subdomains table. The run's scope matcher overlays the
// action, never the class: hostname exclusion in the policy, plus the
// CIDR arm over each host's resolved addresses.
func (r *StageRunner) stageGate(
	ctx context.Context, db *store.DB, progress Progress, matcher scope.Matcher, target string,
) ([]gate.Decision, error) {
	deps := r.Deps
	policy := gate.NewPolicy(deps.Config.Gate, matcher)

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
	dnsRecords, err := db.ListDNS(ctx, "CNAME", maxListRows)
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

	subdomains, err := db.ListSubdomains(ctx, "", maxListRows)
	if err != nil {
		return nil, err
	}
	decisions := make([]gate.Decision, 0, len(subdomains))
	classCounts := map[string]int{}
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
		decision = policy.ApplyResolved(decision, addresses)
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
		classCounts[string(decision.Class)]++
	}
	progress.Logf(ctx, "gate", "info", target, "gate done",
		"%d hosts: %s", len(subdomains), formatSortedCounts(classCounts))
	progress.SetStage(ctx, "gate", len(subdomains), len(subdomains))
	return decisions, nil
}

// stageCatchall computes per-zone content baselines and demotes
// hall-of-mirror hosts to the catchall class, keeping one
// representative per zone fully crawlable so the wildcard app enters
// the normal inventory. Fail-soft: an error aborts the stage and the
// run continues; already-demoted hosts keep their store rows.
//
// The matcher gates everything the stage sends on the wire: a zone
// outside the run's scope is never baselined, so no synthesized probe
// name under an excluded wildcard branch is ever contacted, and
// out-of-scope hosts neither match nor represent a zone.
//
// Takeover invariant: this stage only rewrites gate_class and
// gate_signal on subdomain rows. stageTakeover builds its candidates
// from CNAME records alone and never reads the class, so takeover
// candidacy is structurally unaffected by demotion.
func (r *StageRunner) stageCatchall(
	ctx context.Context, db *store.DB, domain Domain, runID int64,
	progress Progress, decisions []gate.Decision, policy *gate.Policy, matcher scope.Matcher,
) ([]gate.Decision, error) {
	deps := r.Deps
	cfg := deps.Config.Catchall
	target := string(domain)

	apex, err := scope.ApexDomain(target)
	if err != nil {
		return decisions, fmt.Errorf("catchall apex: %w", err)
	}
	dormant, err := db.DormantHostnames(ctx, maxListRows)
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
		Logger:   deps.Logger,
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
		// The probe pool admits full-action customers only: record
		// actions are touch policies or protected classes, and a
		// wildcard-pattern name is a shape, not a resolvable host.
		if decisions[i].Class == gate.ClassCustomer &&
			decisions[i].Action == gate.ActionFull {
			customerHosts = append(customerHosts, hostname)
		}
	}
	if len(aliveHosts) == 0 {
		progress.SetStage(ctx, "catchall", 0, 0)
		progress.Logf(ctx, "catchall", "info", target, "catchall done",
			"0 zones, 0 baselined, 0 matched hosts")
		return decisions, nil
	}

	zones := catchall.ZoneCandidates(aliveHosts, apex)
	// A zone outside the run's scope is a hole, not a candidate: the
	// baseline probes synthesize names under the zone, so candidacy
	// follows a synthesized probe child (CoversZone), not the zone
	// name the apex rule would always admit.
	inScopeZones := make([]string, 0, len(zones))
	for _, zone := range zones {
		if matcher.CoversZone(zone) {
			inScopeZones = append(inScopeZones, zone)
		}
	}
	zones = inScopeZones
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
	// sorted order for deterministic logging. Out-of-scope hosts stay
	// out of the match pool: a host the allowlist rejects neither
	// matches a zone nor becomes its representative.
	baselinedZones := make([]string, 0, len(baselines))
	for zone := range baselines {
		baselinedZones = append(baselinedZones, zone)
	}
	slices.Sort(baselinedZones)

	done := 0
	matchedTotal := 0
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
		matchedTotal += len(matched)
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
			// The policy layer is the single home for the action
			// decision: the demoted class re-enters Apply so force
			// lists keep governing (force_active promotes the host
			// back to a full crawl, force_inactive and unlisted stay
			// record-only), and the scope overlay still rejects it.
			*decision = policy.Apply(*decision)
			decision.Signal = fmt.Sprintf("catchall %s baseline match", zone)
			if err := db.SetSubdomainGate(ctx, host, string(gate.ClassCatchAll), decision.Signal); err != nil {
				return decisions, err
			}
		}

		done++
		progress.SetStage(ctx, "catchall", done, len(baselinedZones))
	}
	progress.Logf(ctx, "catchall", "info", target, "catchall done",
		"%d zones, %d baselined, %d matched hosts",
		len(zones), len(baselines), matchedTotal)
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

// stageSurface crawls every crawlable host through the per-IP
// dispatch coordinator, re-crawls failed hosts once (the second
// pass), and scans optional lane C. The pulse over archived URLs runs
// in its own stage afterwards.
//
// Lane C eligibility joins gate decisions with each hostname's
// resolved addresses. An IP qualifies when a CIDR entry covers it or
// at least one in-scope host resolves to it; nmap.EligibleIPs
// re-classifies raw addresses and cannot see the scope overlay, so
// the exclusion happens here, before candidates exist. Eligibility
// follows the IP, not the host allowlist: a force-inactive host stays
// scan-eligible because the record action governs the crawl and the
// pulse, not the shared infrastructure behind the address, and only
// scope removes an IP from the queue.
func (r *StageRunner) stageSurface(
	ctx context.Context, db *store.DB, domain Domain, runID int64,
	progress Progress, decisions []gate.Decision, matcher scope.Matcher,
) (crawlFailed map[string]bool, err error) {
	deps := r.Deps
	target := string(domain)
	apex, err := scope.ApexDomain(target)
	if err != nil {
		return nil, err
	}
	miner := &recordingMiner{
		db: db, apex: apex, matcher: matcher, sigs: deps.Sigs, cfg: deps.Config,
		runID: runID, progress: progress,
	}

	// Lane A: crawl every crawlable host fully.
	crawler := surface.NewCrawler(deps.Fetch, deps.Sigs, surface.Limits{
		MaxDepth:              deps.Config.Surface.CrawlMaxDepth,
		MaxPagesPerHost:       deps.Config.Surface.MaxPagesPerHost,
		MaxLinksPerPage:       deps.Config.Surface.MaxLinksPerPage,
		MaxFormsPerPage:       deps.Config.Surface.MaxFormsPerPage,
		MaxBundles:            deps.Config.Surface.MaxBundlesPerHost,
		MaxSitemaps:           deps.Config.Surface.MaxSitemapsPerHost,
		MaxChunksPerBundle:    deps.Config.Surface.MaxChunksPerBundle,
		MaxTechLabels:         deps.Config.Surface.MaxTechLabelsPerPage,
		MaxDocPaths:           deps.Config.Surface.MaxPagesPerHost,
		MaxSecrets:            deps.Config.Surface.MaxSecretsPerSource,
		MaxCustomFields:       deps.Config.Surface.MaxCustomFields,
		MaxAssetVersions:      deps.Config.Surface.MaxAssetVersionsPerSource,
		MaxHeaders:            deps.Config.Surface.MaxHeadersPerPage,
		MaxHeaderValueBytes:   deps.Config.Surface.MaxHeaderValueBytes,
		MaxCookies:            deps.Config.Surface.MaxCookiesPerPage,
		MaxParams:             deps.Config.Surface.MaxParamsPerSource,
		MaxIDShapes:           deps.Config.Surface.MaxIDShapesPerSource,
		BundleBodyMaxBytes:    deps.Config.Fetch.BundleBodyMaxBytes,
		SourceMapBodyMaxBytes: deps.Config.Fetch.SourceMapBodyMaxBytes,
		RatePerSecond:         deps.Config.Surface.MaxRequestsPerSecond,
		Burst:                 deps.Config.Surface.Burst,
		Jitter:                deps.Config.Surface.CrawlJitter,
		MaxRendersPerHost:     deps.Config.Render.MaxRendersPerHost,
	}, miner, deps.Logger, deps.Config.Surface.MaxMapFetchesPerRun)
	crawler.OnStats = func(ctx context.Context, stats surface.CrawlStats) {
		progress.Logf(ctx, "surface", "info", stats.Host, "crawl stats",
			"pages %d, bundles %d, elapsed %s",
			stats.Pages, stats.Bundles, stats.Elapsed)
	}

	crawlHosts := splitGateHosts(decisions)
	// Dormant hosts (typed DNS absence observed on a previous crawl or
	// this run's attribution) never re-crawl: dead is not broken.
	dormant, err := db.DormantHostnames(ctx, maxListRows)
	if err != nil {
		return crawlFailed, err
	}
	crawlHosts = dropDormant(crawlHosts, dormant)
	// Subdomain rows double as the host-to-IP map the per-IP dispatch
	// groups on; the same read feeds lane C's eligibility weights below.
	subdomains, err := db.ListSubdomains(ctx, "", maxListRows)
	if err != nil {
		return crawlFailed, err
	}
	ipsByHost := map[string][]string{}
	for _, row := range subdomains {
		ipsByHost[strings.ToLower(row.Hostname)] = row.IPs
	}
	groups := groupHostsByIP(crawlHosts, ipsByHost)
	// The headless render lane: the factory builds the engine once
	// per run, and any failure (disabled lane, missing driver, missing
	// browser) is a fail-soft skip note. The engine serves the crawl
	// phases and closes before the port scan. No crawlable host means
	// no launch.
	var engine RenderEngine
	closeRender := func() {
		if engine == nil {
			return
		}
		_ = engine.Close()
		engine = nil
		crawler.Renderer = nil
		crawler.SharedThrottle = nil
	}
	defer closeRender()
	if len(crawlHosts) > 0 && deps.Render != nil {
		created, newErr := deps.Render()
		if newErr != nil {
			progress.Logf(ctx, "surface", "warn", target,
				"headless render skipped", "%v", newErr)
		} else if !renderEngineIsNil(created) {
			engine = created
			// The crawler shares the engine's per-host throttle so static
			// and render fetches draw from one bucket.
			crawler.Renderer = engine
			crawler.SharedThrottle = engine.Throttle()
			progress.Logf(ctx, "surface", "info", target, "headless render enabled",
				"%d concurrent, %d renders per host, %d requests per render",
				deps.Config.Render.MaxConcurrent,
				deps.Config.Render.MaxRendersPerHost,
				deps.Config.Render.MaxRequestsPerRender)
		}
	}
	miner.hostsTotal = int64(len(crawlHosts))
	progress.SetStage(ctx, "surface", 0, int(miner.hostsTotal))

	// Per-IP dispatch: shared-hosting destinations crawl serially within
	// one IP, distinct IPs proceed in parallel up to crawl_lanes. The
	// ledger parks an IP whose crawl fetches keep timing out and retries
	// one host after the cooldown.
	ledger := surface.NewIPLedger(
		deps.Config.Surface.TarpitThreshold,
		secondsToDuration(deps.Config.Surface.TarpitCooldownSeconds))
	coordinator := &surface.Coordinator{
		Limits: surface.CoordLimits{
			MaxGroups:          deps.Config.Surface.CrawlLanes,
			MaxConcurrentPerIP: deps.Config.Surface.MaxConcurrentPerIP,
		},
		Ledger: ledger,
	}
	coordinator.OnHostDone = crawlHostDoneLogger(ctx, progress, miner, &miner.hostsTotal, "")

	crawler.OnFetchError = func(host, errorText string) {
		ip, ok := firstIP(ipsByHost[strings.ToLower(host)])
		if !ok || !surface.TimeoutShapedText(errorText) {
			return
		}
		coordinator.RecordFetchTimeout(ip)
	}
	// Render-side cross-host redirects land in the same dns rows the
	// static path produces: owner is the crawled host, the target is
	// the destination the browser never reached.
	crawler.OnRedirect = func(ctx context.Context, owner, target string) {
		_ = db.UpsertDNS(ctx, owner, "redirect", target, 0)
	}
	// Budget truncation becomes one warn per host: the vault's logs
	// tool is where the intel cost of the caps surfaces.
	crawler.OnTruncated = func(ctx context.Context, host string, t surface.TruncatedCoverage) {
		progress.Logf(ctx, "surface", "warn", host, "crawl coverage truncated",
			"%d links queued over page budget, %d links past depth, "+
				"%d bundles unmined, %d renders skipped, %d render requests over budget, "+
				"%d renders over body cap, %d doc paths unprobed",
			t.Queued, t.DepthBlocked, t.Bundles, t.Renders, t.RenderRequests,
			t.RenderTruncated, t.Docs)
	}
	// Render-lane diagnostics route into the run log: render failures
	// and wall hits are invisible in the vault otherwise.
	crawler.OnRenderEvent = func(ctx context.Context, host, event, detail string) {
		progress.Logf(ctx, "surface", "warn", host, event, "%s", detail)
	}

	firstResult := crawlFirst(ctx, coordinator, groups, crawler)

	// The all-error check runs only on a completed crawl: a context
	// cancel leaves partial page data, and an all-error verdict against
	// a truncated crawl would be wrong. The dispatch failure set joins
	// the page-state evidence so a host the crawl function errored on
	// is a retry candidate even when its page rows say otherwise.
	crawlFailed = collectCrawlFailed(ctx, db, crawlHosts, firstResult.Failed)

	// Second pass: crawl-failed hosts get one re-crawl through the same
	// coordinator (ledger persists, so a still-parked IP fails fast)
	// so a transient provider clamp recovers within the run. The
	// recompute afterwards leaves crawlFailed carrying the final state
	// the pulse stage's resurrection queue reads.
	var retryResult surface.DispatchResult
	hasRetry := false
	var retryHosts []string
	var retryGroups map[string][]string
	if ctx.Err() == nil && deps.Config.Surface.CrawlRetryPass && len(crawlFailed) > 0 {
		for host := range crawlFailed {
			retryHosts = append(retryHosts, host)
		}
		// Dormancy observed by the first pass's own page callbacks must
		// not re-crawl either: dead is not broken, the retry exists for
		// transient provider clamps only. The set is re-read here so the
		// retry pass never re-reads the stage-start snapshot.
		freshDormant, dormantErr := db.DormantHostnames(ctx, maxListRows)
		if dormantErr != nil {
			return crawlFailed, dormantErr
		}
		retryHosts = dropDormant(retryHosts, freshDormant)
	}
	if len(retryHosts) > 0 {
		progress.Logf(ctx, "surface", "info", target, "crawl retry started",
			"%d crawl-failed hosts re-crawl", len(retryHosts))
		// The retry pass must not re-count the stage counter: the pair
		// already reads the first pass's totals, and hostsDone would
		// climb past hostsTotal.
		coordinator.OnHostDone = crawlHostDoneLogger(ctx, progress, miner, nil, "retry")
		retryGroups = groupHostsByIP(retryHosts, ipsByHost)
		retryResult = crawlFirst(ctx, coordinator, retryGroups, crawler)
		hasRetry = true
		for host := range crawlFailed {
			if !retryResult.Failed[host] {
				delete(crawlFailed, host)
			}
		}
		crawlFailed = collectCrawlFailed(ctx, db, retryHosts, crawlFailed)
	}

	writeCrawlHealth(ctx, db, runID, progress, target,
		mergeCrawlStats(firstResult, retryResult, hasRetry, retryGroups, groups, crawlFailed))
	closeRender()
	progress.Logf(ctx, "surface", "info", target, "crawl done",
		"%d hosts, %d pages, %d crawl failed",
		miner.hostsDone.Load(), miner.pagesDone.Load(), len(crawlFailed))
	ipRecords, err := db.ListIPRecords(ctx, "", deps.Config.IP.MaxUniqueIPs)
	if err != nil {
		return crawlFailed, err
	}
	if deps.Config.Nmap.Enabled {
		lane := &nmap.Lane{
			Scanner:    deps.Scanner,
			ExtraPorts: deps.Config.Nmap.ExtraPorts,
			MaxIPs:     deps.Config.Nmap.MaxIPsPerRun,
			Enabled:    true,
		}
		classifier := r.gateClassifier()
		// The eligibility join lives in the stageSurface doc comment:
		// scope removes IPs, force lists never do.
		subdomains, err := db.ListSubdomains(ctx, "", maxListRows)
		if err != nil {
			return crawlFailed, err
		}
		ipsByHost := map[string][]string{}
		for _, row := range subdomains {
			ipsByHost[strings.ToLower(row.Hostname)] = row.IPs
		}
		nmapEligible := map[string]bool{}
		for _, decision := range decisions {
			if decision.Action == gate.ActionOutOfScope {
				continue
			}
			for _, ipString := range ipsByHost[strings.ToLower(decision.Hostname)] {
				nmapEligible[ipString] = true
			}
		}
		for _, ips := range ipsByHost {
			for _, ipString := range ips {
				if nmapEligible[ipString] {
					continue
				}
				if addr, parseErr := netip.ParseAddr(ipString); parseErr == nil && matcher.MatchesIP(addr) {
					nmapEligible[ipString] = true
				}
			}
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
			if !nmapEligible[record.IP] {
				continue
			}
			class := string(gate.ClassCustomer)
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
		progress.Logf(ctx, "surface", "info", target, "port scan started",
			"%d of %d IPs eligible, enabled %t", len(eligible), len(ipRecords), deps.Config.Nmap.Enabled)
		started := timeNow()
		portRecords, notes, err := lane.Run(ctx, candidates)
		progress.Logf(ctx, "surface", "info", target, "port scan done",
			"%d port records, elapsed %s", len(portRecords), timeNow().Sub(started))
		for _, note := range notes {
			progress.Logf(ctx, "surface", "warn", "", "port scan note", "%s", note)
		}
		if err != nil && ctx.Err() == nil {
			progress.Logf(ctx, "surface", "warn", target, "port scan failed", "%v", err)
		}
		for _, record := range portRecords {
			if err := db.UpsertPort(ctx, store.Port{
				IP: record.IP, Port: record.Port, Proto: record.Proto,
				State: record.State, Service: record.Service,
				Product: record.Product, Version: record.Version,
				Hostnames: record.Hostnames,
			}); err != nil {
				return crawlFailed, err
			}
		}
	}
	return crawlFailed, nil
}

// recordingMiner implements surface.Miner by writing store rows and
// running the mining passes over bundle bodies.
type recordingMiner struct {
	db      *store.DB
	apex    string
	matcher scope.Matcher
	sigs    *signatures.Sets
	cfg     *config.Config
	runID   int64

	progress   Progress
	hostsDone  atomic.Int64
	pagesDone  atomic.Int64
	hostsTotal int64
	blobWarned atomic.Bool
}

func (m *recordingMiner) Page(ctx context.Context, page store.Page, harvested surface.Harvested) {
	if err := m.db.UpsertPage(ctx, page, m.runID); err != nil {
		return
	}
	// A typed NXDOMAIN on a crawl fetch is DNS absence, not a page
	// error: recorded as a dormant marker on the subdomain row so
	// resumption and triage read the host as dead, not broken.
	if page.Error != "" && isNXDomainErrorText(page.Error) {
		_ = m.db.MarkSubdomainDormant(ctx, page.Hostname)
	}
	m.pagesDone.Add(1)
	for _, form := range harvested.Forms {
		_ = m.db.UpsertForm(ctx, page.URL, form.Action, form.Method, form.Enctype, form.Fields)
	}
	// Cross-host redirect intel: the fetch layer refuses to follow, the
	// target lands in the error string, and the structured fact is
	// extracted here into a dns row (owner = page host, rtype
	// redirect, value = target).
	if target, ok := surface.CrossHostRedirectTarget(page.Error); ok {
		_ = m.db.UpsertDNS(ctx, hostOfURL(page.URL), "redirect", target, 0)
	}
	// Page-body routes from the render lane: attribution follows the
	// source, so the routes table carries the page URL where a bundle
	// URL would sit for bundle-mined routes. Route path parameters feed
	// the params table the same way bundle-mined routes do.
	writtenParams := map[string]bool{}
	writeParam := func(name string) {
		key := name + "\x00" + surface.ParamLocationPath
		budget := m.cfg.Surface.MaxParamsPerSource
		if writtenParams[key] || (budget > 0 && len(writtenParams) >= budget) {
			return
		}
		writtenParams[key] = true
		_ = m.db.UpsertParam(ctx, store.PageParam{
			Name: name, Location: surface.ParamLocationPath,
			Hostname: page.Hostname, SourceURL: page.URL,
		}, m.runID)
	}
	for _, route := range harvested.Routes {
		_ = m.db.UpsertRoute(ctx, route.Route, route.Params, page.URL, route.Framework)
		for _, name := range surface.ExtractPathParams(route.Params) {
			writeParam(name)
		}
		for _, name := range surface.ExtractPathParams(route.Route) {
			writeParam(name)
		}
	}
}

// Cat records one cat sighting: the smallest unit of joy in the vault.
func (m *recordingMiner) Cat(ctx context.Context, row store.CatRow) {
	_ = m.db.UpsertCat(ctx, row, m.runID)
}

func (m *recordingMiner) Bundle(
	ctx context.Context, bundleURL, bundleHost string, body []byte, status int,
	truncated bool, fetchErr string,
) {
	bundler := ""
	if body != nil {
		bundler = surface.DetectBundler(body, m.sigs)
	}
	storeBody := len(body) > 0 && status >= 200 && status < 300 &&
		!truncated && m.matcher.MatchesHost(bundleHost)
	stored, err := m.db.StoreBundle(ctx, store.Bundle{
		URL: bundleURL, BundleHost: bundleHost, StatusCode: status,
		Bundler: bundler, Error: fetchErr,
	}, body, storeBody, m.cfg.Storage.MaxBlobBytesPerTarget, m.runID)
	if err != nil {
		m.progress.Logf(ctx, "surface", "warn", bundleHost, "bundle body store failed", "%v", err)
	} else if storeBody && !stored {
		m.warnBlobBudget(ctx, bundleHost)
	}
	if len(body) == 0 {
		return
	}
	if !surface.InScope("https://"+bundleHost, m.apex) {
		// Off-apex bundle: recorded as inventory, never mined for
		// endpoints, secrets, or dependencies.
		return
	}
	inScope := func(endpoint string) bool {
		// A hostless endpoint string is relative to the bundle it
		// was mined from; the bundle host already passed the scope
		// check above, so inherit its decision instead of failing
		// the endpoint for having no host of its own.
		if surface.URLHost(endpoint) == "" {
			return surface.InScope("https://"+bundleHost, m.apex)
		}
		return surface.InScope(endpoint, m.apex)
	}
	endpointHits := surface.ExtractEndpoints(body, m.sigs, m.cfg.Surface.MaxEndpointsPerSource, inScope)
	paramBudget := m.cfg.Surface.MaxParamsPerSource
	shapeBudget := m.cfg.Surface.MaxIDShapesPerSource
	sinkCap := m.cfg.Surface.MaxSinksPerSource
	shapeCount := 0
	sinksWritten := map[string]bool{}
	writtenParams := map[string]bool{}
	writeParam := func(name, location string) {
		key := name + "\x00" + location
		if writtenParams[key] || (paramBudget > 0 && len(writtenParams) >= paramBudget) {
			return
		}
		writtenParams[key] = true
		_ = m.db.UpsertParam(ctx, store.PageParam{
			Name: name, Location: location,
			Hostname: bundleHost, SourceURL: bundleURL,
		}, m.runID)
	}
	writeShape := func(shape surface.IDShapeHit) {
		if shapeBudget > 0 && shapeCount >= shapeBudget {
			return
		}
		shapeCount++
		_ = m.db.UpsertIDShape(ctx, store.PageIDShape{
			Shape: shape.Shape, Prefix: shape.Prefix,
			Hostname: bundleHost, SourceURL: bundleURL,
		}, m.runID)
	}
	for _, hit := range endpointHits {
		_ = m.db.UpsertEndpoint(ctx, hit.Endpoint, bundleURL, hit.InScope, m.runID)
		for _, param := range surface.ExtractURLParams(hit.Endpoint) {
			writeParam(param.Name, param.Location)
		}
		for _, name := range surface.ExtractPathParams(hit.Endpoint) {
			writeParam(name, surface.ParamLocationPath)
		}
		for _, shape := range surface.ExtractIDShapes(hit.Endpoint) {
			writeShape(shape)
		}
	}
	for _, sink := range surface.DetectSinks(body, m.sigs, m.cfg.Surface.MaxSinkSnippetBytes) {
		if sinkCap > 0 && len(sinksWritten) >= sinkCap {
			break
		}
		sinkKey := sink.Name + "\x00" + fmt.Sprint(sink.Offset)
		if sinksWritten[sinkKey] {
			continue
		}
		sinksWritten[sinkKey] = true
		_ = m.db.UpsertSink(ctx, store.SinkRow{
			BundleURL: bundleURL, Name: sink.Name, Receiver: sink.Receiver,
			Preview: sink.Preview, Offset: sink.Offset, Hostname: bundleHost,
		}, m.runID)
	}
	for _, hit := range surface.FindSecrets(body, m.sigs, m.cfg.Surface.MaxSecretsPerSource) {
		_ = m.db.UpsertSecret(ctx, hit.Label, hit.Preview, bundleURL, hit.Confidence, m.runID)
	}
	for _, dep := range surface.ExtractDeps(body, 200) {
		_ = m.db.UpsertBundleDep(ctx, dep.Package, dep.Version, bundleURL, bundleHost,
			bundleDepProvenance(dep.Source))
	}
	for _, route := range surface.ExtractRoutes(body, m.sigs, surface.RouteCapPerSource) {
		_ = m.db.UpsertRoute(ctx, route.Route, route.Params, bundleURL, route.Framework)
		for _, name := range surface.ExtractPathParams(route.Params) {
			writeParam(name, surface.ParamLocationPath)
		}
		for _, name := range surface.ExtractPathParams(route.Route) {
			writeParam(name, surface.ParamLocationPath)
		}
	}
	for _, name := range surface.ExtractAuthHeaderHints(
		body, m.sigs, m.cfg.Surface.MaxAuthHeadersPerSource) {
		_ = m.db.UpsertAuthHeader(ctx, store.AuthHeaderRow{
			Name: name, BundleURL: bundleURL, Hostname: bundleHost,
		}, m.runID)
	}
	// Client-rendered form reconstruction: forms the browser builds
	// from JS are invisible to HTML harvest. The lead carries the
	// bundle URL as page_url so triage reads it as reconstructed, not
	// server-rendered.
	for _, lead := range surface.ExtractFormLeads(body, m.cfg.Surface.MaxFormsPerPage) {
		_ = m.db.UpsertForm(ctx, bundleURL, lead.Action, lead.Method, "", lead.Fields)
	}
	for _, hit := range surface.FindResources(body) {
		_ = m.db.UpsertCustomField(ctx, hit.Label, hit.Value, "resource", bundleURL)
	}
	for _, hit := range surface.ExtractAssetVersions(body, m.sigs, m.cfg.Surface.MaxAssetVersionsPerSource) {
		_ = m.db.UpsertTechVersion(ctx, store.TechVersion{
			Product: hit.Product, Version: hit.Version,
			Source: surface.TechVersionSourceAssetURL, SourceURL: bundleURL,
		})
	}
	if surface.IsServiceWorkerName(bundleURL) {
		for _, hit := range surface.ExtractServiceWorkerCaches(body) {
			_ = m.db.UpsertCustomField(ctx, hit.Label, hit.Value, "service-worker", bundleURL)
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

func (m *recordingMiner) SourceMap(ctx context.Context, record store.SourceMap, body []byte) {
	host := surface.URLHost(record.BundleURL)
	storeBody := len(body) > 0 && m.matcher.MatchesHost(host)
	if storeBody && record.MapURL != "" &&
		(record.StatusCode < 200 || record.StatusCode >= 300) {
		storeBody = false
	}
	stored, err := m.db.StoreSourceMap(ctx, record, body, storeBody,
		m.cfg.Storage.MaxBlobBytesPerTarget)
	if err != nil {
		m.progress.Logf(ctx, "surface", "warn", host, "source map store failed", "%v", err)
		return
	}
	if storeBody && !stored {
		m.warnBlobBudget(ctx, host)
	}
}

// SourceMapAbsent removes a prior stored map for one bundle: the
// callback fires only when the crawl proved no map exists, never on
// fetch-budget exhaustion, so evidence from earlier runs survives.
func (m *recordingMiner) SourceMapAbsent(ctx context.Context, bundleURL string) {
	_ = m.db.DeleteSourceMap(ctx, bundleURL)
}

func (m *recordingMiner) warnBlobBudget(ctx context.Context, host string) {
	if !m.blobWarned.CompareAndSwap(false, true) {
		return
	}
	m.progress.Logf(ctx, "surface", "warn", host, "blob storage budget reached",
		"skipping new body storage above %d bytes per target",
		m.cfg.Storage.MaxBlobBytesPerTarget)
}

func (m *recordingMiner) Doc(ctx context.Context, record store.Doc) {
	_ = m.db.UpsertDoc(ctx, record.Hostname, record.URL, record.DocType, record.StatusCode)
}

func (m *recordingMiner) TechVersion(ctx context.Context, record store.TechVersion) {
	_ = m.db.UpsertTechVersion(ctx, record)
}

// pulseTarget is one entry of the combined pulse queue: the URL to
// check plus whether it is a host probe (its URL is the synthesized
// https://host/ or the http fallback). Host provenance drives the two
// feedback paths: dormancy marking for crawl-failed hosts and never
// for unknown-class ones.
type pulseTarget struct {
	url       string
	host      string
	hostQueue bool
	unknown   bool
}

// pulseEligibleHost is the pure class matrix for host-level pulses.
// Unknown-class hosts always qualify (one liveness GET for dangling
// platform names); customer/proxy qualify only as crawl-failed
// resurrection; catchall, private, and platform never qualify -
// platform hosts are crawled in full and the protected classes stay
// untouched. Dormancy filtering happens before this function.
func pulseEligibleHost(class gate.Class, crawlFailed bool) bool {
	switch class {
	case gate.ClassUnknown:
		return true
	case gate.ClassCustomer, gate.ClassProxy:
		return crawlFailed
	default:
		return false
	}
}

// capPulseHosts applies the per-queue host cap deterministically: the
// input order is stable (decision and set order), truncation is named
// in the run log so the operator sees what was skipped.
func capPulseHosts(
	ctx context.Context, progress Progress, queue, stage string, hosts []string, hostCap int,
) []string {
	if hostCap <= 0 || len(hosts) <= hostCap {
		return hosts
	}
	progress.Logf(ctx, stage, "warn", queue,
		"pulse host cap", "%d of %d %s hosts dropped by the cap",
		len(hosts)-hostCap, len(hosts), queue)
	return hosts[:hostCap]
}

// pulseQueues builds the combined pulse queue: archive URLs scoped to
// gate-approved actions, unknown-class hostnames (config-gated), and
// crawl-failed hostnames filtered through the eligibility matrix.
// Out-of-scope hosts never enter either queue: the action filter, not
// the class, decides. Dormant hosts never enter - dead is dead.
// Targets dedup by URL string (an archived https://host/ and the host
// target are the same check) and by normalized hostname.
//
// The archive-URL arm admits a full action, or a record action whose
// record status is a touch policy (force-inactive). Private ranges,
// catch-all mirrors, and wildcard patterns carry ActionRecord but are
// never probed - the law that outranks the action - and anything
// without a full or record action (unknown reads as nothing) stays
// out.
func pulseQueues(
	ctx context.Context, deps StageDeps, db *store.DB, progress Progress,
	decisions []gate.Decision, crawlFailed map[string]bool,
) ([]pulseTarget, int, int, error) {
	urls, err := db.ListURLs(ctx, deps.Config.Surface.PulseURLsCap)
	if err != nil {
		return nil, 0, 0, err
	}
	seen := map[string]bool{}
	var targets []pulseTarget
	urlCount := 0
	for _, row := range urls {
		host := hostOfURL(row.URL)
		decision, found := decisionOfHost(host, decisions)
		// The touch-policy rule lives in the pulseQueues doc comment:
		// record enters only from a force-inactive decision.
		if !found ||
			(decision.Action != gate.ActionFull && decision.Action != gate.ActionRecord) ||
			(decision.Action == gate.ActionRecord &&
				(decision.Class == gate.ClassPrivate ||
					decision.Class == gate.ClassCatchAll || decision.Wildcard)) {
			continue
		}
		if seen[row.URL] {
			continue
		}
		seen[row.URL] = true
		targets = append(targets, pulseTarget{url: row.URL, host: host})
		urlCount++
	}

	// Host queues: unknown-class from the decisions, crawl-failed from
	// the surface handoff. Dormant hosts never enter - dead is dead.
	dormant, err := db.DormantHostnames(ctx, maxListRows)
	if err != nil {
		return nil, 0, 0, err
	}
	unknownHosts := make([]string, 0, len(decisions))
	for _, decision := range decisions {
		if decision.Class == gate.ClassUnknown && decision.Action != gate.ActionOutOfScope {
			unknownHosts = append(unknownHosts, decision.Hostname)
		}
	}
	unknownHosts = dropDormant(unknownHosts, dormant)
	unknownHosts = capPulseHosts(ctx, progress, "unknown", "pulse",
		unknownHosts, deps.Config.Surface.PulseHostCap)

	crawlFailedHosts := make([]string, 0, len(crawlFailed))
	for host := range crawlFailed {
		crawlFailedHosts = append(crawlFailedHosts, host)
	}
	crawlFailedHosts = dropDormant(crawlFailedHosts, dormant)
	crawlFailedHosts = capPulseHosts(ctx, progress, "crawl-failed", "pulse",
		crawlFailedHosts, deps.Config.Surface.PulseHostCap)

	hostCount := 0
	if deps.Config.Surface.PulseUnknownHosts {
		for _, host := range unknownHosts {
			normalized := strings.ToLower(strings.TrimSuffix(host, "."))
			url := "https://" + normalized + "/"
			if seen[normalized] || seen[url] {
				continue
			}
			seen[normalized] = true
			seen[url] = true
			targets = append(targets, pulseTarget{
				url: url, host: normalized,
				hostQueue: true, unknown: true,
			})
			hostCount++
		}
	}
	for _, host := range crawlFailedHosts {
		normalized := strings.ToLower(strings.TrimSuffix(host, "."))
		url := "https://" + normalized + "/"
		decision, found := decisionOfHost(host, decisions)
		class := gate.ClassUnknown
		if found {
			class = decision.Class
		}
		if decision.Action == gate.ActionOutOfScope ||
			!pulseEligibleHost(class, true) || seen[normalized] || seen[url] {
			continue
		}
		seen[normalized] = true
		seen[url] = true
		targets = append(targets, pulseTarget{
			url: url, host: normalized, hostQueue: true,
		})
		hostCount++
	}
	return targets, urlCount, hostCount, nil
}

// stagePulse runs the pulse liveness stage: archive URLs scoped to
// gate-approved actions, unknown-class hostnames (one GET each, the
// dangling-name liveness evidence), and crawl-failed hostnames (the
// resurrection check). All targets go through one checker and one
// throttle. Pulse results carry run provenance; a crawl-failed host
// whose pulse error is typed DNS absence is marked dormant, agreeing
// with the crawl's own rule. Unknown-class hosts are never
// dormancy-marked: their class already tells the story.
func (r *StageRunner) stagePulse(
	ctx context.Context, db *store.DB, domain Domain, runID int64,
	progress Progress, decisions []gate.Decision, crawlFailed map[string]bool,
) error {
	deps := r.Deps
	target := string(domain)

	targets, urlCount, hostCount, err := pulseQueues(
		ctx, deps, db, progress, decisions, crawlFailed)
	if err != nil {
		return err
	}

	progress.SetStage(ctx, "pulse", 0, len(targets))
	progress.Logf(ctx, "pulse", "info", target, "pulse started",
		"%d urls, %d hosts", urlCount, hostCount)

	checker := &surface.PulseChecker{
		Client: deps.Fetch,
		Sigs:   deps.Sigs,
		Limiter: surface.NewThrottle(
			deps.Config.Surface.PulseRequestsPerSecond, deps.Config.Surface.Burst,
			deps.Config.Surface.PulseJitter),
		Workers: deps.Config.Surface.PulseMaxWorkers,
		Logger:  deps.Logger,
		// Incremental persistence: every completed check is upserted as
		// it lands, so a cancel keeps the probe work already paid for
		// and a resume re-probes only the missing rows. The write uses a
		// cancel-detached context - the caller's ctx governs whether new
		// probes start, not whether finished evidence is recorded.
		OnResult: func(result surface.PulseResult) {
			if result.URL == "" || result.Classification == "" {
				return
			}
			writeCtx := context.WithoutCancel(ctx)
			if err := db.UpsertPulseResult(writeCtx, store.PulseResult{
				URL: result.URL, Classification: result.Classification,
				StatusCode: result.StatusCode, Title: result.Title, FinalURL: result.FinalURL,
				DenialShape: result.DenialShape,
			}, timeNow(), runID); err != nil {
				progress.Logf(ctx, "pulse", "warn", target,
					"pulse write failed", "%s: %v", result.URL, err)
			}
		},
	}
	pulseResults, err := checker.Run(ctx, pulseTargetURLs(targets))
	if err != nil && ctx.Err() == nil {
		progress.Logf(ctx, "pulse", "warn", target, "pulse partial failure", "%v", err)
	}
	resultsByUrl := map[string]surface.PulseResult{}
	for _, result := range pulseResults {
		if result.URL == "" {
			continue
		}
		resultsByUrl[result.URL] = result
	}

	classificationCounts := map[string]int{}
	done := 0
	for _, entry := range targets {
		result, ok := resultsByUrl[entry.url]
		if entry.hostQueue && ok {
			result = pulseHostWithFallback(ctx, deps, progress, entry, result)
			resultsByUrl[entry.url] = result
			if result.Classification != "" && result.URL != "" {
				// The fallback's outcome supersedes the first attempt's
				// stored row.
				writeCtx := context.WithoutCancel(ctx)
				if err := db.UpsertPulseResult(writeCtx, store.PulseResult{
					URL: result.URL, Classification: result.Classification,
					StatusCode: result.StatusCode, Title: result.Title, FinalURL: result.FinalURL,
					DenialShape: result.DenialShape,
				}, timeNow(), runID); err != nil {
					progress.Logf(ctx, "pulse", "warn", target,
						"pulse write failed", "%s: %v", result.URL, err)
				}
			}
		}
		if result.Classification != "" {
			classificationCounts[result.Classification]++
		}
		// Dormancy evidence: a host-queue failure that is typed DNS
		// absence on both schemes marks the subdomain dormant, agreeing
		// with the crawl's own rule. Unknown-class hosts are exempt:
		// their class already tells the story. The gate runs on the
		// recorded error text - no extra probe, no extra request.
		if pulseMarksDormant(entry, result) {
			if err := db.MarkSubdomainDormant(ctx, entry.host); err != nil {
				return err
			}
		}
		if ctx.Err() != nil {
			// Stop and keep: the run is canceling, everything written so
			// far survives. The error propagates like the sibling stages
			// so the stage contract never misreads a stop as success.
			return ctx.Err()
		}
		done++
		progress.SetStage(ctx, "pulse", done, len(targets))
	}
	progress.Logf(ctx, "pulse", "info", target, "pulse done",
		"%d urls: %s", len(targets), formatSortedCounts(classificationCounts))
	return nil
}

// pulseHostWithFallback retries a failed host probe once over http:
// an https-only failure shape (TLS-against-plaintext, refused port)
// is a scheme problem, not an answered server. The gate is the first
// attempt's error text - a tarpitting IP or any timeout-shaped
// failure never earns the second request. The fallback's
// classification replaces the failed attempt's.
func pulseHostWithFallback(
	ctx context.Context, deps StageDeps, progress Progress,
	entry pulseTarget, first surface.PulseResult,
) surface.PulseResult {
	if first.Classification != surface.ClassificationFailed ||
		!isSchemeFallbackErrorText(first.ErrorText) {
		return first
	}
	fallbackURL := "http://" + entry.host + "/"
	fallbackResults, err := (&surface.PulseChecker{
		Client: deps.Fetch,
		Sigs:   deps.Sigs,
		Limiter: surface.NewThrottle(
			deps.Config.Surface.PulseRequestsPerSecond, deps.Config.Surface.Burst,
			deps.Config.Surface.PulseJitter),
		Workers: 1,
		Logger:  deps.Logger,
	}).Run(ctx, []string{fallbackURL})
	if err != nil || len(fallbackResults) == 0 || fallbackResults[0].URL == "" {
		return first
	}
	progress.Logf(ctx, "pulse", "debug", entry.host,
		"pulse scheme fallback", "%s -> %s", first.URL, fallbackURL)
	return fallbackResults[0]
}

// pulseMarksDormant is the stage's single dormancy gate: a host-queue
// failure carrying typed DNS-absence text on a named, non-unknown-class
// host marks the subdomain dormant. The test pins this exact function
// so the shipped condition cannot drift from the tested one.
func pulseMarksDormant(target pulseTarget, result surface.PulseResult) bool {
	return target.hostQueue && result.Classification == surface.ClassificationFailed &&
		!target.unknown && target.host != "" &&
		isNXDomainErrorText(result.ErrorText)
}

// pulseTargetURLs extracts the URL strings from the combined queue.
func pulseTargetURLs(targets []pulseTarget) []string {
	urls := make([]string, 0, len(targets))
	for _, target := range targets {
		urls = append(urls, target.url)
	}
	return urls
}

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
	dnsRecords, err := db.ListDNS(ctx, "CNAME", maxListRows)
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
		candidates[i].NXDomain = isTypedNXDomain(resolveErr)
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

// stageCVE runs the end-of-run vulnerability pass.
func (r *StageRunner) stageCVE(ctx context.Context, db *store.DB, domain Domain, progress Progress) error {
	deps := r.Deps
	target := string(domain)

	var inputs []cve.ProductInput
	seenVersions := map[string]bool{}
	seenProducts := map[string]bool{}
	// Decomposed tech_versions inventory: the primary CVE input, built
	// by the crawl's tech regex, custom field, and asset URL evidence.
	techVersions, err := db.ListTechVersions(ctx, "", maxListRows)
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
	bundleDeps, err := db.ListBundleDeps(ctx, maxListRows)
	if err != nil {
		return err
	}
	for _, dep := range bundleDeps {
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
	memo := dbMemo{db: db, ttlHours: deps.Config.CVE.MemoTTLHours}
	// CVE progress runs through the single counter: evaluated products
	// out of the product total. The totals are known before the pass
	// starts, so the display is honest from the first poll.
	progress.SetStage(ctx, "cve", 0, len(inputs))
	findings, err := passer.Run(ctx, inputs, memo,
		deps.Config.CVE.MaxProductsPerPass, deps.Config.CVE.ResultCap,
		func(product string, index, total int) {
			// index -1 is the pass's failure summary, not a progress
			// tick: SetStage would corrupt the counter, so it only logs.
			if index < 0 {
				progress.Logf(ctx, "cve", "warn", target, "cve products failed", "%s", product)
				return
			}
			progress.SetStage(ctx, "cve", index, total)
		})
	if err != nil && ctx.Err() == nil {
		return err
	}
	// One advisory can match several products in the same pass (keyword
	// search overlap). Merge the product sets before writing so the
	// stored row attributes the CVE to every product it matched, not
	// just the last writer.
	byID := map[string]*store.CVE{}
	var ordered []*store.CVE
	for _, finding := range findings {
		if existing, ok := byID[finding.ID]; ok {
			merged := make([]string, 0, len(existing.MatchedPackages)+len(finding.MatchedPackages))
			merged = append(merged, existing.MatchedPackages...)
			merged = append(merged, finding.MatchedPackages...)
			slices.Sort(merged)
			existing.MatchedPackages = slices.Compact(merged)
			continue
		}
		row := &store.CVE{
			ID: finding.ID, Sources: finding.Sources, Published: finding.Published,
			CVSS: finding.CVSS, KEV: finding.KEV, EPSS: finding.EPSS,
			NPMSScore: finding.NPMSScore, Description: finding.Description,
			MatchedPackages: finding.MatchedPackages,
		}
		byID[finding.ID] = row
		ordered = append(ordered, row)
	}
	for _, row := range ordered {
		if err := db.UpsertCVE(ctx, *row); err != nil {
			return err
		}
	}
	progress.Logf(ctx, "cve", "info", target, "cve pass done",
		"%d products, %d findings", len(inputs), len(findings))
	return nil
}

// dbMemo adapts the store's cve_memo table to the cve.MemoStore
// interface.
type dbMemo struct {
	db       *store.DB
	ttlHours int
}

func (m dbMemo) Get(ctx context.Context, product, queryKey string) (string, error) {
	return m.db.GetCVEMemo(ctx, product, queryKey,
		time.Duration(m.ttlHours)*time.Hour)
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
		case gate.ActionRecord, gate.ActionNothing, gate.ActionOutOfScope:
			// recorded only; out-of-scope never crawls
		}
	}
	return full
}

// groupHostsByIP buckets crawl hosts by their first resolved IP; a
// host with no parseable address forms its own singleton group keyed
// by the host itself. Grouping is a pacing heuristic, not a
// correctness boundary: a round-robin host may land in one group
// while its other IP gets no crawl. Hostname-keyed groups carry no
// IP attribution and writeCrawlHealth skips them.
func groupHostsByIP(hosts []string, ipsByHost map[string][]string) map[string][]string {
	groups := map[string][]string{}
	for _, host := range hosts {
		ip, ok := firstIP(ipsByHost[strings.ToLower(host)])
		if !ok {
			ip = host
		}
		groups[ip] = append(groups[ip], host)
	}
	return groups
}

// firstIP returns the first resolved address of a host. Entries that
// do not parse as an address never qualify: the IPs column can carry
// a CNAME chain hostname, and that entry is not an IP key.
func firstIP(ips []string) (string, bool) {
	for _, ip := range ips {
		if ip == "" {
			continue
		}
		if _, err := netip.ParseAddr(ip); err == nil {
			return ip, true
		}
	}
	return "", false
}

// crawlFirst dispatches every group through the coordinator. The
// caller's crawl wrapper runs the crawler for one host; fetch-level
// timeout events reach the ledger through the crawler's OnFetchError
// hook, so this call only passes the crawl function.
func crawlFirst(
	ctx context.Context, coordinator *surface.Coordinator,
	groups map[string][]string, crawler *surface.Crawler,
) surface.DispatchResult {
	return coordinator.DispatchCrawl(ctx, groups, func(host string) error {
		return crawler.Crawl(ctx, host, "https://"+host+"/")
	})
}

// crawlHostDoneLogger builds the OnHostDone callback for one dispatch
// pass. The counting variant increments the stage counter and logs
// progress lines; the retry variant (countLabel "retry", counter nil)
// only logs failures, so a second pass never pushes the done/total
// pair past the first pass's totals. countLabel distinguishes a
// retry-pass log line from a first-pass one.
func crawlHostDoneLogger(
	ctx context.Context, progress Progress, miner *recordingMiner,
	hostsTotal *int64, countLabel string,
) func(ip, host string, crawlErr error, failed bool) {
	return func(ip, host string, crawlErr error, failed bool) {
		if crawlErr != nil && ctx.Err() == nil {
			if countLabel != "" {
				progress.Logf(ctx, "surface", "warn", host, countLabel+" crawl failed", "%v", crawlErr)
			} else {
				progress.Logf(ctx, "surface", "warn", host, "crawl failed", "%v", crawlErr)
			}
		}
		if hostsTotal == nil {
			return
		}
		done := miner.hostsDone.Add(1)
		progress.SetStage(ctx, "surface", int(done), int(*hostsTotal))
	}
}

// collectCrawlFailed merges the dispatch failure set with the page
// evidence: a host whose page rows are all errors (or absent) joins
// the retry candidates, and an already-failed host stays failed when
// its page state agrees. The context check guards the page reads on
// a cancelled crawl: partial page data is never a verdict.
func collectCrawlFailed(
	ctx context.Context, db *store.DB, hosts []string, failed map[string]bool,
) map[string]bool {
	merged := make(map[string]bool, len(failed))
	for host := range failed {
		merged[strings.ToLower(host)] = true
	}
	if ctx.Err() != nil {
		return merged
	}
	for _, host := range hosts {
		lower := strings.ToLower(host)
		errored, total, err := db.HostPageErrorState(ctx, host)
		if err != nil {
			continue
		}
		if total == 0 || errored == total {
			merged[lower] = true
		}
	}
	return merged
}

// mergeCrawlStats folds the first and second dispatch passes into the
// final per-IP health aggregates: totals stay the first pass's, the
// final failure count comes from the settled crawlFailed set, hosts
// recovered are the retry hosts that set no longer lists (attributed
// through the retry grouping), and the ledger evidence sums across
// both passes. hasRetry false yields the first pass unchanged.
func mergeCrawlStats(
	first, retry surface.DispatchResult, hasRetry bool,
	retryGroups, groups map[string][]string, finalFailed map[string]bool,
) surface.DispatchResult {
	merged := surface.DispatchResult{GroupStats: map[string]*surface.GroupStat{}}
	for ip, stat := range first.GroupStats {
		copyStat := *stat
		copyStat.HostsRecovered = 0
		merged.GroupStats[ip] = &copyStat
	}
	if hasRetry {
		for ip, stat := range retry.GroupStats {
			target, ok := merged.GroupStats[ip]
			if !ok {
				continue
			}
			target.FetchTimeouts += stat.FetchTimeouts
			target.ParkEvents += stat.ParkEvents
			target.CooldownRetries += stat.CooldownRetries
		}
		for ip, hosts := range retryGroups {
			target, ok := merged.GroupStats[ip]
			if !ok {
				continue
			}
			for _, host := range hosts {
				if !finalFailed[strings.ToLower(host)] {
					target.HostsRecovered++
				}
			}
		}
	}
	for ip, hosts := range groups {
		target, ok := merged.GroupStats[ip]
		if !ok {
			continue
		}
		failedCount := 0
		for _, host := range hosts {
			if finalFailed[strings.ToLower(host)] {
				failedCount++
			}
		}
		target.HostsFailed = failedCount
	}
	return merged
}

// writeCrawlHealth persists one row per crawled IP from the dispatch
// aggregates. Hostname-keyed groups (hosts with no resolved address)
// carry no IP to attribute a row to and stay out of the table. A
// cancelled crawl's partial aggregates never persist: an outcome ok
// row for a host never crawled is false evidence. Fail-soft: a
// health-row write error is logged and never fails the stage - the
// evidence is observability, not inventory.
func writeCrawlHealth(
	ctx context.Context, db *store.DB, runID int64, progress Progress,
	target string, result surface.DispatchResult,
) {
	if ctx.Err() != nil {
		return
	}
	for ip, stat := range result.GroupStats {
		if _, parseErr := netip.ParseAddr(ip); parseErr != nil {
			continue
		}
		outcome := store.CrawlOutcomeOK
		switch {
		case stat.ParkEvents > 0:
			outcome = store.CrawlOutcomeTarpitted
		case stat.HostsFailed == stat.HostsTotal:
			outcome = store.CrawlOutcomeFailed
		}
		row := store.CrawlHealth{
			RunID: runID, IP: ip,
			HostsTotal: stat.HostsTotal, HostsFailed: stat.HostsFailed,
			HostsRecovered: stat.HostsRecovered, FetchTimeouts: stat.FetchTimeouts,
			ParkEvents: stat.ParkEvents, CooldownRetries: stat.CooldownRetries,
			Outcome: outcome,
		}
		if err := db.UpsertCrawlHealth(ctx, row); err != nil {
			progress.Logf(ctx, "surface", "warn", target,
				"crawl health write failed", "ip %s: %v", ip, err)
		}
	}
}

// decisionOfHost finds the gate decision for a host,
// case-insensitively; not found is a typed bool, and callers treat a
// missing decision as unknown-class with no allowed action.
func decisionOfHost(host string, decisions []gate.Decision) (gate.Decision, bool) {
	for _, decision := range decisions {
		if strings.EqualFold(decision.Hostname, host) {
			return decision, true
		}
	}
	return gate.Decision{}, false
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

// apexFor resolves a target domain to its registrable apex via the
// public suffix list. Scout-stage scope checks need the apex before the
// surface stage computes its own; the error is collapsed to the empty
// string because a caller that cannot resolve an apex has no scope
// check to run, and every call site treats empty as "out of scope".
func apexFor(target string) string {
	apex, err := scope.ApexDomain(target)
	if err != nil {
		return ""
	}
	return apex
}
