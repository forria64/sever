package jobs

import (
	"context"
	"sync"

	"golang.org/x/sync/errgroup"

	"github.com/forria64/sever/internal/discovery"
	"github.com/forria64/sever/internal/extract"
	"github.com/forria64/sever/internal/stagekit"
	"github.com/forria64/sever/internal/store"
)

// stageDiscovery runs the passive fan-out: enum, archives, DNS sweep,
// wildcard, mail, RDAP concurrently, all upserting incrementally.
func (r *StageRunner) stageDiscovery(
	ctx context.Context, db *store.DB, domain Domain, runID int64, progress Progress,
) error {
	deps := r.Deps
	target := string(domain)
	// Plain group, not WithContext: discovery is fail-soft per source. A
	// single failing source must never cancel the sibling fan-out mid-
	// flight; each source logs its own problems and the merged wait
	// error is only a summary line.
	var group errgroup.Group

	var wildcard discovery.WildcardBaseline
	var records []discovery.SweepRecord
	var sweepErr error
	var enumRecords []discovery.HostnameRecord
	var enumProblems []string
	var enumStats []discovery.SourceStat
	var enumSkipped int
	var archiveRecords []discovery.URLRecord
	var archiveProblems []string
	var archiveStats []discovery.SourceStat
	var archiveSkipped int
	var mailResult discovery.MailResult
	var mailErr error
	var rdapResult discovery.RDAPResult
	var mu sync.Mutex

	group.Go(func() error {
		baseline, err := discovery.DetectWildcard(ctx, deps.Resolver, target)
		mu.Lock()
		wildcard = baseline
		mu.Unlock()
		if err != nil {
			progress.Logf(ctx, "discovery", "warn", target, "wildcard detection failed", "%v", err)
		}
		return nil
	})
	group.Go(func() error {
		sweep, err := discovery.SweepTarget(ctx, deps.Resolver, target)
		mu.Lock()
		records = sweep
		sweepErr = err
		mu.Unlock()
		return err
	})
	group.Go(func() error {
		opts := discovery.EnumOptions{
			EnumTimeoutSeconds: deps.Config.Discovery.EnumTimeoutSeconds,
			Dork: discovery.DorkOptions{
				TimeoutSeconds: deps.Config.Discovery.DorkTimeoutSeconds,
				PaceDDG:        deps.Config.Discovery.DDGPaceSeconds,
				PaceBing:       deps.Config.Discovery.BingPaceSeconds,
				PaceMojeek:     deps.Config.Discovery.MojeekPaceSeconds,
				PaceYandex:     deps.Config.Discovery.YandexPaceSeconds,
				MaxPages:       deps.Config.Discovery.DorkMaxPages,
				MaxRequests:    deps.Config.Discovery.MaxDorkRequests,
				Engines:        deps.Config.Discovery.DorkEngines,
				Dorks:          deps.Config.Discovery.Dorks,
			},
		}
		pull, err := discovery.RunEnum(ctx, deps.Fetch.HTTP, target,
			deps.Config.Discovery.ArchiveURLCap, opts)
		mu.Lock()
		enumRecords = pull.Records
		enumProblems = pull.Problems
		enumStats = pull.Stats
		enumSkipped = pull.Skipped
		mu.Unlock()
		return err
	})
	group.Go(func() error {
		merged, err := discovery.RunArchives(ctx, deps.Fetch.HTTP, target, deps.Config.Discovery.ArchiveURLCap,
			discovery.ArchiveOptions{
				TimeoutSeconds: deps.Config.Discovery.ArchiveTimeoutSeconds,
				Workers:        deps.Config.Discovery.ArchiveWorkers,
			})
		mu.Lock()
		archiveRecords = merged.Records
		archiveProblems = merged.Problems
		archiveStats = merged.Stats
		archiveSkipped = merged.Skipped
		mu.Unlock()
		return err
	})
	group.Go(func() error {
		result, err := discovery.RunMail(ctx, deps.Resolver, target)
		mu.Lock()
		mailResult = result
		mailErr = err
		mu.Unlock()
		return err
	})
	group.Go(func() error {
		result := discovery.RunRDAP(ctx, deps.Fetch.HTTP, target)
		mu.Lock()
		rdapResult = result
		mu.Unlock()
		return nil
	})
	if err := group.Wait(); err != nil && ctx.Err() == nil {
		progress.Logf(ctx, "discovery", "warn", target, "discovery partial failure", "%v", err)
	}
	// Archive yield is observable: a silent zero is indistinguishable
	// from a working pull without this line, and a zero queue surfaces
	// only much later as an empty pulse. Failed or degraded sources
	// ride along as named warns - rate limits and blocks stop hiding.
	progress.Logf(ctx, "discovery", "info", target, "archive pull done",
		"%d urls, %d subdomains", len(archiveRecords), len(enumRecords))
	for _, problem := range archiveProblems {
		progress.Logf(ctx, "discovery", "warn", target, "archive source problem", "%s", problem)
	}
	for _, problem := range enumProblems {
		progress.Logf(ctx, "discovery", "warn", target, "enum source problem", "%s", problem)
	}
	if archiveSkipped > 0 {
		progress.Logf(ctx, "discovery", "warn", target, "archive url cap",
			"%d urls dropped by archive_url_cap", archiveSkipped)
	}
	if enumSkipped > 0 {
		progress.Logf(ctx, "discovery", "warn", target, "enum hostname cap",
			"%d hostnames dropped by archive_url_cap", enumSkipped)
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
			progress.Logf(ctx, "discovery", "warn", target, "source health write failed",
				"enum %s: %v", stat.Source, err)
		}
	}
	for _, stat := range archiveStats {
		if err := db.UpsertSourceHealth(ctx, store.SourceHealth{
			RunID: runID, Kind: "archive", Source: stat.Source,
			Reported: stat.Count, Status: store.HealthStatus(stat.Count, stat.Error),
			Error: stat.Error,
		}); err != nil {
			progress.Logf(ctx, "discovery", "warn", target, "source health write failed",
				"archive %s: %v", stat.Source, err)
		}
	}
	for _, record := range enumRecords {
		if err := db.UpsertSubdomain(ctx, record.Hostname, record.Sources, now, runID); err != nil {
			progress.Logf(ctx, "discovery", "warn", record.Hostname, "subdomain write failed", "%v", err)
		}
	}
	for _, record := range records {
		if err := db.UpsertDNS(ctx, record.Owner, record.RType, record.Value, 0, runID); err != nil {
			progress.Logf(ctx, "discovery", "warn", record.Owner, "dns write failed", "%v", err)
		}
	}
	for _, record := range archiveRecords {
		if err := db.UpsertURL(ctx, record.URL, record.Sources, runID); err != nil {
			progress.Logf(ctx, "discovery", "warn", record.URL, "url write failed", "%v", err)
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
		host := stagekit.HostOfURL(record.URL)
		if host == "" || archiveHosts[host] {
			continue
		}
		archiveHosts[host] = true
		if !extract.InScope("https://"+host+"/", apexFor(target)) {
			continue
		}
		source := "archive-host"
		if len(record.Sources) > 0 && record.Sources[0] != "" {
			source = record.Sources[0] + "-host"
		}
		if err := db.UpsertSubdomain(ctx, host, []string{source}, now, runID); err != nil {
			progress.Logf(ctx, "discovery", "warn", host, "subdomain write failed", "%v", err)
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
		progress.Logf(ctx, "discovery", "warn", target,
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
	progress.SetStage(ctx, "discovery", 0, len(enumRecords))

	// Bounded permutation resolution under the wildcard suppression
	// baseline.
	discoveryDone := func() {
		progress.Logf(ctx, "discovery", "info", target, "discovery done",
			"%d subdomains, %d urls, %d dns records",
			len(enumRecords), len(archiveRecords), len(records))
	}
	if wildcard.DeepWildcarded {
		progress.Logf(ctx, "discovery", "info", target, "deep wildcard detected",
			"takeover candidacy and permutation stages suppressed")
		discoveryDone()
		return nil
	}
	known := map[string]bool{}
	discovered := make([]string, 0, len(enumRecords))
	for _, record := range enumRecords {
		known[record.Hostname] = true
		discovered = append(discovered, record.Hostname)
	}
	candidates := discovery.GenerateCandidates(discovered, target)
	budget := discovery.NewQueryBudget(deps.Config.Discovery.MaxResolutionQueries)
	// The counter shows the found base plus pending permutations, not a
	// frozen zero that reads as "enum found nothing".
	progress.SetStage(ctx, "discovery", len(enumRecords), len(enumRecords)+len(candidates))
	report := discovery.ResolveCandidates(ctx, deps.Resolver, candidates, budget, known, target,
		deps.Config.Discovery.ResolutionWorkers)
	if report.Skipped > 0 {
		progress.Logf(ctx, "discovery", "warn", target, "resolution budget exhausted",
			"%d candidates skipped by max_resolution_queries", report.Skipped)
	}
	for _, alive := range report.Alive {
		if err := db.UpsertSubdomain(ctx, alive, []string{"permutation"}, now, runID); err != nil {
			progress.Logf(ctx, "discovery", "warn", alive, "subdomain write failed", "%v", err)
		}
	}
	progress.SetStage(ctx, "discovery", len(enumRecords)+len(report.Alive),
		len(enumRecords)+len(candidates))
	progress.Logf(ctx, "discovery", "info", target, "permutation resolution done",
		"alive %d, queries %d", len(report.Alive), report.QueriesSpent)
	discoveryDone()
	return nil
}
