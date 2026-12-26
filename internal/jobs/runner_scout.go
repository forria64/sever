package jobs

import (
	"context"
	"sync"

	"golang.org/x/sync/errgroup"

	"github.com/forria64/sever/internal/extract"
	"github.com/forria64/sever/internal/scout"
	"github.com/forria64/sever/internal/stagekit"
	"github.com/forria64/sever/internal/store"
)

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
	var enumSkipped int
	var archiveRecords []scout.URLRecord
	var archiveProblems []string
	var archiveStats []scout.SourceStat
	var archiveSkipped int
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
		enumSkipped = pull.Skipped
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
		archiveSkipped = merged.Skipped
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
	if archiveSkipped > 0 {
		progress.Logf(ctx, "scout", "warn", target, "archive url cap",
			"%d urls dropped by archive_url_cap", archiveSkipped)
	}
	if enumSkipped > 0 {
		progress.Logf(ctx, "scout", "warn", target, "enum hostname cap",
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
