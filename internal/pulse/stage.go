package pulse

import (
	"context"
	"log/slog"
	"sort"
	"strings"
	"time"

	"github.com/forria64/sever/internal/fetch"
	"github.com/forria64/sever/internal/gate"
	"github.com/forria64/sever/internal/pacing"
	"github.com/forria64/sever/internal/signatures"
	"github.com/forria64/sever/internal/stagekit"
	"github.com/forria64/sever/internal/store"
)

// StageLimits carries the pulse config values the stage needs.
type StageLimits struct {
	URLsCap           int
	HostCap           int
	UnknownHosts      bool
	RequestsPerSecond float64
	Burst             int
	Jitter            float64
	MaxWorkers        int
}

// StageInput carries everything the pulse stage needs from the run.
type StageInput struct {
	DB          *store.DB
	RunID       int64
	Target      string
	Progress    stagekit.Progress
	Fetch       *fetch.Client
	Sigs        *signatures.Sets
	Logger      *slog.Logger
	Decisions   []gate.Decision
	CrawlFailed map[string]bool
	Limits      StageLimits
	Now         func() time.Time
}

// Target is one entry of the combined pulse queue: the URL to
// check plus whether it is a host probe (its URL is the synthesized
// https://host/ or the http fallback). Host provenance drives the two
// feedback paths: dormancy marking for crawl-failed hosts and never
// for unknown-class ones.
type Target struct {
	URL       string
	Host      string
	HostQueue bool
	Unknown   bool
}

// EligibleHost is the pure class matrix for host-level pulses.
// Unknown-class hosts always qualify (one liveness GET for dangling
// platform names); customer/proxy qualify only as crawl-failed
// resurrection; catchall, private, and platform never qualify -
// platform hosts are crawled in full and the protected classes stay
// untouched. Dormancy filtering happens before this function.
func EligibleHost(class gate.Class, crawlFailed bool) bool {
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
	ctx context.Context, progress stagekit.Progress, queue, stage string, hosts []string, hostCap int,
) []string {
	if hostCap <= 0 || len(hosts) <= hostCap {
		return hosts
	}
	progress.Logf(ctx, stage, "warn", queue,
		"pulse host cap", "%d of %d %s hosts dropped by the cap",
		len(hosts)-hostCap, len(hosts), queue)
	return hosts[:hostCap]
}

// Queues builds the combined pulse queue: archive URLs scoped to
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
func Queues(
	ctx context.Context, in StageInput, progress stagekit.Progress,
) ([]Target, int, int, error) {
	urls, err := in.DB.ListURLs(ctx, in.Limits.URLsCap)
	if err != nil {
		return nil, 0, 0, err
	}
	if in.Limits.URLsCap > 0 {
		total, countErr := in.DB.CountURLs(ctx)
		if countErr != nil {
			return nil, 0, 0, countErr
		}
		if total > len(urls) {
			progress.Logf(ctx, "pulse", "warn", "urls", "pulse url cap",
				"%d of %d urls kept", len(urls), total)
		}
	}
	dormant, err := in.DB.DormantHostnames(ctx, stagekit.MaxListRows)
	if err != nil {
		return nil, 0, 0, err
	}
	seen := map[string]bool{}
	var targets []Target
	urlCount := 0
	for _, row := range urls {
		host := stagekit.HostOfURL(row.URL)
		if dormant[strings.ToLower(host)] {
			continue
		}
		decision, found := stagekit.DecisionOfHost(host, in.Decisions)
		// The touch-policy rule lives in the Queues doc comment:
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
		targets = append(targets, Target{URL: row.URL, Host: host})
		urlCount++
	}

	// Host queues: unknown-class from the decisions, crawl-failed from
	// the surface handoff. Dormant hosts never enter - dead is dead.
	unknownHosts := make([]string, 0, len(in.Decisions))
	for _, decision := range in.Decisions {
		if decision.Class == gate.ClassUnknown && decision.Action != gate.ActionOutOfScope {
			unknownHosts = append(unknownHosts, decision.Hostname)
		}
	}
	unknownHosts = stagekit.DropDormant(unknownHosts, dormant)
	unknownHosts = capPulseHosts(ctx, progress, "unknown", "pulse",
		unknownHosts, in.Limits.HostCap)

	crawlFailedHosts := make([]string, 0, len(in.CrawlFailed))
	for host := range in.CrawlFailed {
		crawlFailedHosts = append(crawlFailedHosts, host)
	}
	sort.Strings(crawlFailedHosts)
	crawlFailedHosts = stagekit.DropDormant(crawlFailedHosts, dormant)
	crawlFailedHosts = capPulseHosts(ctx, progress, "crawl-failed", "pulse",
		crawlFailedHosts, in.Limits.HostCap)

	hostCount := 0
	if in.Limits.UnknownHosts {
		for _, host := range unknownHosts {
			normalized := strings.ToLower(strings.TrimSuffix(host, "."))
			url := "https://" + normalized + "/"
			if seen[normalized] || seen[url] {
				continue
			}
			seen[normalized] = true
			seen[url] = true
			targets = append(targets, Target{
				URL: url, Host: normalized,
				HostQueue: true, Unknown: true,
			})
			hostCount++
		}
	}
	for _, host := range crawlFailedHosts {
		normalized := strings.ToLower(strings.TrimSuffix(host, "."))
		url := "https://" + normalized + "/"
		decision, found := stagekit.DecisionOfHost(host, in.Decisions)
		if !found {
			continue
		}
		class := decision.Class
		if decision.Action == gate.ActionOutOfScope ||
			!EligibleHost(class, true) || seen[normalized] || seen[url] {
			continue
		}
		seen[normalized] = true
		seen[url] = true
		targets = append(targets, Target{
			URL: url, Host: normalized, HostQueue: true,
			Unknown: class == gate.ClassUnknown,
		})
		hostCount++
	}
	return targets, urlCount, hostCount, nil
}

// Run runs the pulse liveness stage: archive URLs scoped to
// gate-approved actions, unknown-class hostnames (one GET each, the
// dangling-name liveness evidence), and crawl-failed hostnames (the
// resurrection check). All targets go through one checker and one
// throttle. Pulse results carry run provenance; a crawl-failed host
// whose pulse error is typed DNS absence is marked dormant, agreeing
// with the crawl's own rule. Unknown-class hosts are never
// dormancy-marked: their class already tells the story.
func Run(ctx context.Context, in StageInput) error {
	progress := in.Progress
	target := in.Target

	targets, urlCount, hostCount, err := Queues(ctx, in, progress)
	if err != nil {
		return err
	}

	progress.SetStage(ctx, "pulse", 0, len(targets))
	progress.Logf(ctx, "pulse", "info", target, "pulse started",
		"%d urls, %d hosts", urlCount, hostCount)

	limiter := pacing.NewThrottle(
		in.Limits.RequestsPerSecond, in.Limits.Burst, in.Limits.Jitter)
	checker := &PulseChecker{
		Client:  in.Fetch,
		Sigs:    in.Sigs,
		Limiter: limiter,
		Workers: in.Limits.MaxWorkers,
		Logger:  in.Logger,
		// Incremental persistence: every completed check is upserted as
		// it lands, so a cancel keeps the probe work already paid for
		// and a resume re-probes only the missing rows. The write uses a
		// cancel-detached context - the caller's ctx governs whether new
		// probes start, not whether finished evidence is recorded.
		OnResult: func(result PulseResult) {
			if result.URL == "" || result.Classification == "" {
				return
			}
			writeCtx := context.WithoutCancel(ctx)
			if err := in.DB.UpsertPulseResult(writeCtx, store.PulseResult{
				URL: result.URL, Classification: result.Classification,
				StatusCode: result.StatusCode, Title: result.Title, FinalURL: result.FinalURL,
				DenialShape: result.DenialShape,
			}, now(in), in.RunID); err != nil {
				progress.Logf(ctx, "pulse", "warn", target,
					"pulse write failed", "%s: %v", result.URL, err)
			}
		},
	}
	pulseResults, err := checker.Run(ctx, TargetURLs(targets))
	if err != nil && ctx.Err() == nil {
		progress.Logf(ctx, "pulse", "warn", target, "pulse partial failure", "%v", err)
	}
	resultsByUrl := map[string]PulseResult{}
	for _, result := range pulseResults {
		if result.URL == "" {
			continue
		}
		resultsByUrl[result.URL] = result
	}

	classificationCounts := map[string]int{}
	done := 0
	for _, entry := range targets {
		result, ok := resultsByUrl[entry.URL]
		if entry.HostQueue && ok {
			result = HostWithFallback(ctx, in, progress, limiter, entry, result)
			resultsByUrl[entry.URL] = result
			if result.Classification != "" && result.URL != "" {
				// The fallback's outcome supersedes the first attempt's
				// stored row.
				writeCtx := context.WithoutCancel(ctx)
				if err := in.DB.UpsertPulseResult(writeCtx, store.PulseResult{
					URL: result.URL, Classification: result.Classification,
					StatusCode: result.StatusCode, Title: result.Title, FinalURL: result.FinalURL,
					DenialShape: result.DenialShape,
				}, now(in), in.RunID); err != nil {
					progress.Logf(ctx, "pulse", "warn", target,
						"pulse write failed", "%s: %v", result.URL, err)
				}
			}
		}
		if result.Classification != "" {
			classificationCounts[result.Classification]++
		}
		// Dormancy evidence: a host-queue failure with typed DNS
		// absence marks the subdomain dormant, agreeing with the
		// crawl's own rule. Unknown-class hosts are exempt.
		if MarksDormant(entry, result) {
			if err := in.DB.MarkSubdomainDormant(ctx, entry.Host); err != nil {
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
		"%d urls: %s", len(targets), stagekit.FormatSortedCounts(classificationCounts))
	return nil
}

// pulseHostWithFallback retries a failed host probe once over http:
// an https-only failure shape (TLS-against-plaintext, refused port)
// is a scheme problem, not an answered server. The gate is the first
// attempt's error text - a tarpitting IP or any timeout-shaped
// failure never earns the second request. The fallback's
// classification replaces the failed attempt's.
func HostWithFallback(
	ctx context.Context, in StageInput, progress stagekit.Progress,
	limiter PulseLimiter, entry Target, first PulseResult,
) PulseResult {
	if first.Classification != ClassificationFailed ||
		!stagekit.IsSchemeFallbackErrorText(first.ErrorText) {
		return first
	}
	fallbackURL := "http://" + entry.Host + "/"
	if limiter == nil {
		limiter = pacing.NewThrottle(
			in.Limits.RequestsPerSecond, in.Limits.Burst, in.Limits.Jitter)
	}
	fallbackResults, err := (&PulseChecker{
		Client:  in.Fetch,
		Sigs:    in.Sigs,
		Limiter: limiter,
		Workers: 1,
		Logger:  in.Logger,
	}).Run(ctx, []string{fallbackURL})
	if err != nil || len(fallbackResults) == 0 || fallbackResults[0].URL == "" {
		return first
	}
	progress.Logf(ctx, "pulse", "debug", entry.Host,
		"pulse scheme fallback", "%s -> %s", first.URL, fallbackURL)
	result := fallbackResults[0]
	result.URL = entry.URL
	result.FinalURL = fallbackURL
	return result
}

// MarksDormant is the stage's single dormancy gate: a host-queue
// failure carrying typed DNS-absence evidence on a named,
// non-unknown-class host marks the subdomain dormant. The test pins
// this exact function so the shipped condition cannot drift.
func MarksDormant(target Target, result PulseResult) bool {
	return target.HostQueue && result.Classification == ClassificationFailed &&
		!target.Unknown && target.Host != "" && result.DNSAbsent
}

func now(in StageInput) time.Time {
	if in.Now != nil {
		return in.Now()
	}
	return time.Now()
}

// TargetURLs extracts the URL strings from the combined queue.
func TargetURLs(targets []Target) []string {
	urls := make([]string, 0, len(targets))
	for _, target := range targets {
		urls = append(urls, target.URL)
	}
	return urls
}
