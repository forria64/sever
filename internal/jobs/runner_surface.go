package jobs

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/forria64/sever/internal/config"
	"github.com/forria64/sever/internal/extract"
	"github.com/forria64/sever/internal/gate"
	"github.com/forria64/sever/internal/nmap"
	"github.com/forria64/sever/internal/scope"
	"github.com/forria64/sever/internal/signatures"
	"github.com/forria64/sever/internal/stagekit"
	"github.com/forria64/sever/internal/store"
	"github.com/forria64/sever/internal/surface"
)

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
	miner := &recordingMiner{
		db: db, matcher: matcher, sigs: deps.Sigs, cfg: deps.Config,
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
		MaxCustomFieldMatches: deps.Config.Surface.MaxCustomFieldMatches,
		MaxAssetVersions:      deps.Config.Surface.MaxAssetVersionsPerSource,
		MaxHeaders:            deps.Config.Surface.MaxHeadersPerPage,
		MaxHeaderValueBytes:   deps.Config.Surface.MaxHeaderValueBytes,
		MaxCookies:            deps.Config.Surface.MaxCookiesPerPage,
		MaxParams:             deps.Config.Surface.MaxParamsPerSource,
		MaxIDShapes:           deps.Config.Surface.MaxIDShapesPerSource,
		MaxRoutesPerSource:    deps.Config.Surface.MaxRoutesPerSource,
		BundleBodyMaxBytes:    deps.Config.Fetch.BundleBodyMaxBytes,
		SourceMapBodyMaxBytes: deps.Config.Fetch.SourceMapBodyMaxBytes,
		RatePerSecond:         deps.Config.Surface.MaxRequestsPerSecond,
		Burst:                 deps.Config.Surface.Burst,
		Jitter:                deps.Config.Surface.CrawlJitter,
		MaxRendersPerHost:     deps.Config.Render.MaxRendersPerHost,
	}, miner, deps.Logger, deps.Config.Surface.MaxMapFetchesPerRun)
	crawler.HostInScope = matcher.MatchesHost
	crawler.OnStats = nil // per-host crawl stats stay in slog, not the target log

	crawlHosts := stagekit.SplitGateHosts(decisions)
	// Dormant hosts (typed DNS absence observed on a previous crawl or
	// this run's attribution) never re-crawl: dead is not broken.
	dormant, err := db.DormantHostnames(ctx, stagekit.MaxListRows)
	if err != nil {
		return crawlFailed, err
	}
	crawlHosts = stagekit.DropDormant(crawlHosts, dormant)
	// Subdomain rows double as the host-to-IP map the per-IP dispatch
	// groups on; the same read feeds lane C's eligibility weights below.
	subdomains, err := db.ListSubdomains(ctx, "", stagekit.MaxListRows)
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
		_ = db.UpsertDNS(ctx, owner, "redirect", target, 0, runID)
	}
	// Budget truncation becomes one warn per host: the vault's logs
	// tool is where the intel cost of the caps surfaces.
	crawler.OnTruncated = func(ctx context.Context, host string, t surface.TruncatedCoverage) {
		progress.Logf(ctx, "surface", "warn", host, "crawl coverage truncated",
			"%d links queued over page budget, %d links past depth, "+
				"%d bundles unmined, %d chunks unmined, %d maps skipped, "+
				"%d renders skipped, %d render requests over budget, "+
				"%d renders over body cap, %d doc paths unprobed, "+
				"%d links/%d forms/%d routes/%d headers/%d cookies/%d params/%d shapes/%d sitemaps dropped, "+
				"%d custom fields/%d asset versions/%d source map secrets capped",
			t.Queued, t.DepthBlocked, t.Bundles, t.Chunks, t.Maps,
			t.Renders, t.RenderRequests, t.RenderTruncated, t.Docs,
			t.Links, t.Forms, t.Routes, t.Headers, t.Cookies, t.Params, t.Shapes, t.Sitemaps,
			t.CustomFields, t.AssetVersions, t.SourceMapSecrets)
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
		freshDormant, dormantErr := db.DormantHostnames(ctx, stagekit.MaxListRows)
		if dormantErr != nil {
			return crawlFailed, dormantErr
		}
		retryHosts = stagekit.DropDormant(retryHosts, freshDormant)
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
		subdomains, err := db.ListSubdomains(ctx, "", stagekit.MaxListRows)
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
		for hostname, ips := range ipsByHost {
			if !matcher.MatchesHost(hostname) {
				continue
			}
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
		eligibleTotal := 0
		for _, candidate := range candidates {
			if !candidate.Proxied && !candidate.Private && candidate.Class == "customer" {
				eligibleTotal++
			}
		}
		if eligibleTotal > deps.Config.Nmap.MaxIPsPerRun {
			progress.Logf(ctx, "surface", "warn", target, "nmap ip cap applied",
				"%d of %d eligible IPs scanned", deps.Config.Nmap.MaxIPsPerRun, eligibleTotal)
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
			}, runID); err != nil {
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
	matcher scope.Matcher
	sigs    *signatures.Sets
	cfg     *config.Config
	runID   int64

	progress   Progress
	hostsDone  atomic.Int64
	pagesDone  atomic.Int64
	hostsTotal int64
	blobWarned atomic.Bool

	writeMu     sync.Mutex
	writeWarned map[string]bool
}

func (m *recordingMiner) writeFailed(ctx context.Context, host, operation string, err error) {
	if err == nil {
		return
	}
	key := strings.ToLower(host) + "\x00" + operation
	m.writeMu.Lock()
	if m.writeWarned == nil {
		m.writeWarned = map[string]bool{}
	}
	if m.writeWarned[key] {
		m.writeMu.Unlock()
		return
	}
	m.writeWarned[key] = true
	m.writeMu.Unlock()
	m.progress.Logf(ctx, "surface", "warn", host, "mining write failed", "%s: %v", operation, err)
}

func (m *recordingMiner) Page(ctx context.Context, page store.Page, harvested extract.Harvested) {
	if err := m.db.UpsertPage(ctx, page, m.runID); err != nil {
		m.writeFailed(ctx, page.Hostname, "page", err)
		return
	}
	// A typed NXDOMAIN on a crawl fetch is DNS absence, not a page
	// error: recorded as a dormant marker on the subdomain row so
	// resumption and triage read the host as dead, not broken.
	if page.NXDomain {
		err := m.db.MarkSubdomainDormant(ctx, page.Hostname)
		m.writeFailed(ctx, page.Hostname, "dormancy marker", err)
	}
	m.pagesDone.Add(1)
	for _, form := range harvested.Forms {
		err := m.db.UpsertForm(ctx, page.URL, form.Action, form.Method, form.Enctype, form.Fields, m.runID)
		m.writeFailed(ctx, page.Hostname, "page form", err)
	}
	// Cross-host redirect intel: the fetch layer refuses to follow and
	// carries the structured destination into the page callback.
	if page.RedirectTarget != "" {
		err := m.db.UpsertDNS(ctx, stagekit.HostOfURL(page.URL), "redirect", page.RedirectTarget, 0, m.runID)
		m.writeFailed(ctx, page.Hostname, "redirect record", err)
	}
	// Page-body routes from the render lane: attribution follows the
	// source, so the routes table carries the page URL where a bundle
	// URL would sit for bundle-mined routes. Route path parameters feed
	// the params table the same way bundle-mined routes do.
	seenPageParams := map[string]bool{}
	writtenPageParams := 0
	skippedPageParams := 0
	writeParam := func(name string) {
		key := name + "\x00" + extract.ParamLocationPath
		budget := m.cfg.Surface.MaxParamsPerSource
		if seenPageParams[key] {
			return
		}
		seenPageParams[key] = true
		if budget > 0 && writtenPageParams >= budget {
			skippedPageParams++
			return
		}
		writtenPageParams++
		m.writeFailed(ctx, page.Hostname, "page param", m.db.UpsertParam(ctx, store.PageParam{
			Name: name, Location: extract.ParamLocationPath,
			Hostname: page.Hostname, SourceURL: page.URL,
		}, m.runID))
	}
	for _, route := range harvested.Routes {
		err := m.db.UpsertRoute(ctx, route.Route, route.Params, page.URL, route.Framework, m.runID)
		m.writeFailed(ctx, page.Hostname, "page route", err)
		for _, name := range extract.ExtractPathParams(route.Params) {
			writeParam(name)
		}
		for _, name := range extract.ExtractPathParams(route.Route) {
			writeParam(name)
		}
	}
	if skippedPageParams > 0 {
		m.progress.Logf(ctx, "surface", "warn", page.Hostname, "page params cap applied",
			"%d params skipped by max_params_per_source", skippedPageParams)
	}
}

// Cat records one cat sighting: the smallest unit of joy in the vault.
func (m *recordingMiner) Cat(ctx context.Context, row store.CatRow) {
	m.writeFailed(ctx, row.Hostname, "cat sighting", m.db.UpsertCat(ctx, row, m.runID))
}

func (m *recordingMiner) Bundle(
	ctx context.Context, bundleURL, bundleHost string, body []byte, status int,
	truncated bool, fetchErr string,
) {
	bundler := ""
	if body != nil {
		bundler = extract.DetectBundler(body, m.sigs)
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
	if !m.matcher.MatchesHost(bundleHost) {
		// Out-of-scope bundle: recorded as inventory, never mined for
		// endpoints, secrets, or dependencies.
		return
	}
	inScope := func(endpoint string) bool {
		// A hostless endpoint string is relative to the bundle it
		// was mined from; the bundle host already passed the scope
		// check above, so inherit its decision instead of failing
		// the endpoint for having no host of its own.
		if extract.URLHost(endpoint) == "" {
			return m.matcher.MatchesHost(bundleHost)
		}
		return m.matcher.MatchesHost(extract.URLHost(endpoint))
	}
	endpointHits, skippedEndpoints := extract.ExtractEndpointsCounted(
		body, m.sigs, m.cfg.Surface.MaxEndpointsPerSource, inScope)
	paramBudget := m.cfg.Surface.MaxParamsPerSource
	shapeBudget := m.cfg.Surface.MaxIDShapesPerSource
	sinkCap := m.cfg.Surface.MaxSinksPerSource
	shapeCount := 0
	sinksWritten := map[string]bool{}
	writtenParams := map[string]bool{}
	skippedParams, skippedShapes, skippedSinks := 0, 0, 0
	writeParam := func(name, location string) {
		key := name + "\x00" + location
		if writtenParams[key] {
			return
		}
		if paramBudget > 0 && len(writtenParams) >= paramBudget {
			skippedParams++
			return
		}
		writtenParams[key] = true
		m.writeFailed(ctx, bundleHost, "bundle param", m.db.UpsertParam(ctx, store.PageParam{
			Name: name, Location: location,
			Hostname: bundleHost, SourceURL: bundleURL,
		}, m.runID))
	}
	writeShape := func(shape extract.IDShapeHit) {
		if shapeBudget > 0 && shapeCount >= shapeBudget {
			skippedShapes++
			return
		}
		shapeCount++
		m.writeFailed(ctx, bundleHost, "id shape", m.db.UpsertIDShape(ctx, store.PageIDShape{
			Shape: shape.Shape, Prefix: shape.Prefix,
			Hostname: bundleHost, SourceURL: bundleURL,
		}, m.runID))
	}
	for _, hit := range endpointHits {
		err := m.db.UpsertEndpoint(ctx, hit.Endpoint, bundleURL, hit.InScope, m.runID)
		m.writeFailed(ctx, bundleHost, "endpoint", err)
		for _, param := range extract.ExtractURLParams(hit.Endpoint) {
			writeParam(param.Name, param.Location)
		}
		for _, name := range extract.ExtractPathParams(hit.Endpoint) {
			writeParam(name, extract.ParamLocationPath)
		}
		for _, shape := range extract.ExtractIDShapes(hit.Endpoint) {
			writeShape(shape)
		}
	}
	for _, sink := range extract.DetectSinks(body, m.sigs, m.cfg.Surface.MaxSinkSnippetBytes) {
		if sinkCap > 0 && len(sinksWritten) >= sinkCap {
			skippedSinks++
			continue
		}
		sinkKey := sink.Name + "\x00" + fmt.Sprint(sink.Offset)
		if sinksWritten[sinkKey] {
			continue
		}
		sinksWritten[sinkKey] = true
		m.writeFailed(ctx, bundleHost, "sink", m.db.UpsertSink(ctx, store.SinkRow{
			BundleURL: bundleURL, Name: sink.Name, Receiver: sink.Receiver,
			Preview: sink.Preview, Offset: sink.Offset, Hostname: bundleHost,
		}, m.runID))
	}
	if skippedParams+skippedShapes+skippedSinks > 0 {
		m.progress.Logf(ctx, "surface", "warn", bundleHost, "mining cap applied",
			"params=%d shapes=%d sinks=%d", skippedParams, skippedShapes, skippedSinks)
	}
	secretHits, skippedSecrets := extract.FindSecretsCounted(
		body, m.sigs, m.cfg.Surface.MaxSecretsPerSource)
	for _, hit := range secretHits {
		err := m.db.UpsertSecret(ctx, hit.Label, hit.Preview, bundleURL, hit.Confidence, m.runID)
		m.writeFailed(ctx, bundleHost, "secret", err)
	}
	depHits, skippedDeps := extract.ExtractDepsCounted(body, m.cfg.Surface.MaxDepsPerSource)
	for _, dep := range depHits {
		err := m.db.UpsertBundleDep(ctx, dep.Package, dep.Version, bundleURL, bundleHost,
			bundleDepProvenance(dep.Source), m.runID)
		m.writeFailed(ctx, bundleHost, "bundle dep", err)
	}
	routeHits, skippedRoutes := extract.ExtractRoutesCounted(
		body, m.sigs, m.cfg.Surface.MaxRoutesPerSource)
	for _, route := range routeHits {
		err := m.db.UpsertRoute(ctx, route.Route, route.Params, bundleURL, route.Framework, m.runID)
		m.writeFailed(ctx, bundleHost, "bundle route", err)
		for _, name := range extract.ExtractPathParams(route.Params) {
			writeParam(name, extract.ParamLocationPath)
		}
		for _, name := range extract.ExtractPathParams(route.Route) {
			writeParam(name, extract.ParamLocationPath)
		}
	}
	authHints, skippedAuth := extract.ExtractAuthHeaderHintsCounted(
		body, m.sigs, m.cfg.Surface.MaxAuthHeadersPerSource)
	for _, name := range authHints {
		m.writeFailed(ctx, bundleHost, "auth header", m.db.UpsertAuthHeader(ctx, store.AuthHeaderRow{
			Name: name, BundleURL: bundleURL, Hostname: bundleHost,
		}, m.runID))
	}
	// Client-rendered form reconstruction: forms the browser builds
	// from JS are invisible to HTML harvest. The lead carries the
	// bundle URL as page_url so triage reads it as reconstructed, not
	// server-rendered.
	formLeads, skippedFormFields := extract.ExtractFormLeadsCounted(
		body, m.cfg.Surface.MaxFormFieldsPerForm)
	for _, lead := range formLeads {
		err := m.db.UpsertForm(ctx, bundleURL, lead.Action, lead.Method, "", lead.Fields, m.runID)
		m.writeFailed(ctx, bundleHost, "form lead", err)
	}
	resourceHits, skippedResources := extract.FindResourcesCounted(body, m.cfg.Surface.MaxCustomFields)
	for _, hit := range resourceHits {
		err := m.db.UpsertCustomField(ctx, hit.Label, hit.Value, "resource", bundleURL, m.runID)
		m.writeFailed(ctx, bundleHost, "resource field", err)
	}
	assetVersions, skippedAssetVersions := extract.ExtractAssetVersionsCounted(
		body, m.sigs, m.cfg.Surface.MaxAssetVersionsPerSource)
	for _, hit := range assetVersions {
		m.writeFailed(ctx, bundleHost, "asset version", m.db.UpsertTechVersion(ctx, store.TechVersion{
			Product: hit.Product, Version: hit.Version,
			Source: extract.TechVersionSourceAssetURL, SourceURL: bundleURL,
		}, m.runID))
	}
	caps := make([]string, 0, 9)
	appendCap := func(name string, count int) {
		if count > 0 {
			caps = append(caps, fmt.Sprintf("%s=%d", name, count))
		}
	}
	appendCap("endpoints", skippedEndpoints)
	appendCap("secrets", skippedSecrets)
	appendCap("deps", skippedDeps)
	appendCap("routes", skippedRoutes)
	appendCap("auth_headers", skippedAuth)
	appendCap("form_fields", skippedFormFields)
	appendCap("resources", skippedResources)
	appendCap("asset_versions", skippedAssetVersions)
	if len(caps) > 0 {
		m.progress.Logf(ctx, "surface", "warn", bundleHost, "mining cap reached",
			"%s", strings.Join(caps, ", "))
	}
	if extract.IsServiceWorkerName(bundleURL) {
		for _, hit := range extract.ExtractServiceWorkerCaches(body) {
			err := m.db.UpsertCustomField(ctx, hit.Label, hit.Value, "service-worker", bundleURL, m.runID)
			m.writeFailed(ctx, bundleHost, "service worker cache", err)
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
	if source == extract.DepSourcePath {
		return bundleDepProvenancePath
	}
	return bundleDepProvenanceBanner
}

func (m *recordingMiner) SourceMap(ctx context.Context, record store.SourceMap, body []byte) {
	host := extract.URLHost(record.BundleURL)
	storeBody := len(body) > 0 && m.matcher.MatchesHost(host)
	if storeBody && record.MapURL != "" &&
		(record.StatusCode < 200 || record.StatusCode >= 300) {
		storeBody = false
	}
	stored, err := m.db.StoreSourceMap(ctx, record, body, storeBody,
		m.cfg.Storage.MaxBlobBytesPerTarget, m.runID)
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
	m.writeFailed(ctx, extract.URLHost(bundleURL), "source map delete", m.db.DeleteSourceMap(ctx, bundleURL))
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
	err := m.db.UpsertDoc(ctx, record.Hostname, record.URL, record.DocType, record.StatusCode, m.runID)
	m.writeFailed(ctx, record.Hostname, "doc", err)
}

func (m *recordingMiner) TechVersion(ctx context.Context, record store.TechVersion) {
	m.writeFailed(ctx, extract.URLHost(record.SourceURL), "tech version", m.db.UpsertTechVersion(ctx, record, m.runID))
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
