// Package surface runs the active stage: paced crawling, HTML harvest,
// bundle mining, doc-path probing, and dispatch across hosts. Extraction
// transforms live in internal/extract, wordlist probing in internal/enum,
// spec probing in internal/spec, and liveness checks in internal/pulse.
package surface

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/net/html"

	"github.com/forria64/sever/internal/catchall"
	"github.com/forria64/sever/internal/extract"
	"github.com/forria64/sever/internal/fetch"
	"github.com/forria64/sever/internal/pacing"
	"github.com/forria64/sever/internal/render"
	"github.com/forria64/sever/internal/signatures"
	"github.com/forria64/sever/internal/stagekit"
	"github.com/forria64/sever/internal/store"
)

// Limits captures the crawl knobs from config.
type Limits struct {
	MaxDepth              int
	MaxPagesPerHost       int
	MaxLinksPerPage       int
	MaxFormsPerPage       int
	MaxBundles            int
	MaxSitemaps           int
	MaxChunksPerBundle    int
	MaxTechLabels         int
	MaxDocPaths           int
	MaxSecrets            int
	MaxCustomFields       int
	MaxCustomFieldMatches int
	MaxAssetVersions      int
	MaxHeaders            int
	MaxHeaderValueBytes   int
	MaxCookies            int
	MaxParams             int
	MaxIDShapes           int
	MaxRoutesPerSource    int
	BundleBodyMaxBytes    int64
	SourceMapBodyMaxBytes int64
	RatePerSecond         float64
	Burst                 int
	Jitter                float64
	// MaxRendersPerHost bounds the optional headless render lane: the
	// budget is spent before each render, zero disables the lane.
	MaxRendersPerHost int
}

// CrawlStats is the per-host outcome of one crawl.
type CrawlStats struct {
	Host    string
	Pages   int
	Bundles int
	Elapsed time.Duration
	// Truncated carries what the host's budgets left unexplored: the
	// queue still held entries when the page budget ran out, bundles
	// seen but unmined, renders skipped, renders over the body cap,
	// doc paths unprobed. Zero fields mean full coverage; the jobs
	// layer turns nonzero fields into one warn per host.
	Truncated TruncatedCoverage
}

// TruncatedCoverage counts what one host crawl's budgets left behind.
type TruncatedCoverage struct {
	// Queued is the number of discovered same-host links still in the
	// queue when the page budget stopped the loop.
	Queued int
	// DepthBlocked is the number of same-host links not enqueued
	// because the depth guard rejected their parent page.
	DepthBlocked int
	// Bundles counts bundle URLs seen but not mined.
	Bundles int
	// Renders counts pages that would have rendered but the render
	// budget was spent.
	Renders int
	// RenderRequests counts renders whose request cap tripped, leaving
	// later browser subresources unserviced.
	RenderRequests int
	// RenderTruncated counts renders discarded because the navigation
	// body or serialized DOM exceeded the render body cap.
	RenderTruncated int
	// Docs counts unique extension-bearing links unprobed for the doc
	// budget.
	Docs int
	// Maps counts source-map fetches skipped by the run-wide budget.
	Maps int
	// Chunks counts chunk bundles seen but left unmined by the budget.
	Chunks int
	// Links, Forms, Routes, Headers, Cookies, Params, Shapes, and Sitemaps
	// count page-level harvest entries dropped by their caps.
	Links    int
	Forms    int
	Routes   int
	Headers  int
	Cookies  int
	Params   int
	Shapes   int
	Sitemaps int
	// CustomFields, AssetVersions, and SourceMapSecrets count extraction
	// hits dropped by their caps on crawled and source-map bodies.
	CustomFields     int
	AssetVersions    int
	SourceMapSecrets int
}

// any reports whether any budget truncated this crawl.
func (t TruncatedCoverage) any() bool {
	return t.Queued > 0 || t.DepthBlocked > 0 || t.Bundles > 0 ||
		t.Renders > 0 || t.RenderRequests > 0 || t.RenderTruncated > 0 ||
		t.Docs > 0 || t.Maps > 0 || t.Chunks > 0 || t.Links > 0 ||
		t.Forms > 0 || t.Routes > 0 || t.Headers > 0 || t.Cookies > 0 || t.Params > 0 ||
		t.Shapes > 0 || t.Sitemaps > 0 || t.CustomFields > 0 ||
		t.AssetVersions > 0 || t.SourceMapSecrets > 0
}

// maxCatMatchesPerPage bounds one pattern's count per body: a page
// with ten thousand paw emoji is one page, not a denial on the miner.
const maxCatMatchesPerPage = 100

// Miner is the callback set the crawl feeds: the jobs layer supplies
// implementations that write records and run mining passes.
type Miner interface {
	Page(ctx context.Context, page store.Page, harvested extract.Harvested)
	Bundle(ctx context.Context, bundleURL, bundleHost string, body []byte, status int, truncated bool, fetchErr string)
	SourceMap(ctx context.Context, record store.SourceMap, body []byte)
	SourceMapAbsent(ctx context.Context, bundleURL string)
	Doc(ctx context.Context, record store.Doc)
	TechVersion(ctx context.Context, record store.TechVersion)
	Cat(ctx context.Context, row store.CatRow)
}

// Crawler is the per-host BFS engine.
type Crawler struct {
	Client *fetch.Client
	Sigs   *signatures.Sets
	Limits Limits
	Miner  Miner
	Logger *slog.Logger
	// Renderer, when set, is the headless render lane: HTML pages
	// re-render in a local browser after the static harvest and the
	// rendered DOM feeds the same sequence. Nil disables the lane.
	Renderer render.Renderer
	// HostInScope, when set, gates chunk and source-map mining to hosts
	// inside the accepted run scope.
	HostInScope func(host string) bool
	// SharedThrottle, when set, is the render engine's per-host
	// throttle: static fetches and render-bridge fetches for the same
	// host draw from one bucket instead of two. Nil keeps a crawl-local
	// throttle.
	SharedThrottle *render.Throttle
	// OnStats, when set, is called once per host crawl with the
	// outcome summary.
	OnStats func(ctx context.Context, stats CrawlStats)
	// OnFetchError, when set, fires for every failed fetch attempt
	// (robots, page, doc-probe, bundle, and sitemap) with the crawl
	// host and the error text: the tarpit ledger's per-fetch event
	// source.
	OnFetchError func(host, errorText string)
	// OnRedirect, when set, fires for every render whose bridge
	// aborted a cross-host redirect: the static crawl never sees
	// JS-initiated navigations, so the render lane is their only
	// witness. owner is the crawled host, target the redirect
	// destination host:port.
	OnRedirect func(ctx context.Context, owner, target string)
	// OnTruncated, when set, fires once per host crawl whose budgets
	// left coverage behind: the jobs layer turns it into a run-log
	// warn so the intel cost of the caps is visible in the vault.
	OnTruncated func(ctx context.Context, host string, truncated TruncatedCoverage)
	// OnRenderEvent, when set, carries render-lane diagnostics (a
	// failed render, a truncated render, a wall-marker hit) into the
	// run log: the vault's logs tool is the operator's only window,
	// and slog stderr is not it.
	OnRenderEvent func(ctx context.Context, host, event, detail string)
	// mapFetchesRemaining is the run-wide source-map fetch budget.
	// Shared by concurrent crawl lanes, so it is atomic.
	mapFetchesRemaining atomic.Int64
}

// fetchFailed feeds one fetch error to the OnFetchError callback when
// wired; nil-callback and nil-error are both no-ops.
func (c *Crawler) fetchFailed(host, errorText string) {
	if c.OnFetchError != nil && errorText != "" {
		c.OnFetchError(host, errorText)
	}
}

// NewCrawler builds the crawler with the run-wide map budget applied.
func NewCrawler(
	client *fetch.Client, sets *signatures.Sets, limits Limits,
	miner Miner, logger *slog.Logger, mapBudget int,
) *Crawler {
	if mapBudget < 0 {
		mapBudget = 0
	}
	crawler := &Crawler{
		Client: client,
		Sigs:   sets,
		Limits: limits,
		Miner:  miner,
		Logger: logger,
	}
	crawler.mapFetchesRemaining.Store(int64(mapBudget))
	return crawler
}

// crawlPacer is the wait seam shared by the static crawl and optional
// render-lane throttle.
type crawlPacer interface {
	Wait(ctx context.Context) error
}

// sharedHostPacer adapts the engine's host-keyed throttle to one
// crawled host.
type sharedHostPacer struct {
	throttle *render.Throttle
	host     string
}

func (p sharedHostPacer) Wait(ctx context.Context) error {
	return p.throttle.Wait(ctx, p.host)
}

// Crawl runs the BFS over one host starting from the seed URL. Seeds
// from robots.txt and sitemaps merge into the queue first; body-hash
// dedup collapses identical content, except pages the render lane is
// about to re-render; each page is tech-fingerprinted and mined.
// Fail-soft per fetch: a dead host is one record.
func (c *Crawler) Crawl(ctx context.Context, host, seed string) error {
	started := time.Now()
	var throttle crawlPacer
	if c.SharedThrottle != nil {
		key := render.HostKey(seed)
		if key == "" {
			key = strings.ToLower(host)
		}
		throttle = sharedHostPacer{throttle: c.SharedThrottle, host: key}
	} else {
		throttle = pacing.NewThrottle(c.Limits.RatePerSecond, c.Limits.Burst, c.Limits.Jitter)
	}

	visited := map[string]bool{}
	seen := map[string]bool{}
	hashes := map[string]bool{}
	chunksSeen := map[string]bool{}
	type item struct {
		url   string
		depth int
	}
	queue := []item{{url: seed, depth: 0}}
	seen[dedupKey(seed, c.Sigs)] = true

	var truncated TruncatedCoverage
	seedURLs, skippedSitemaps := c.robotsSeeds(ctx, throttle, host, seed)
	truncated.Sitemaps += skippedSitemaps
	for _, seedURL := range seedURLs {
		seen[dedupKey(seedURL, c.Sigs)] = true
		queue = append(queue, item{url: seedURL, depth: 1})
	}

	minedBundles := 0
	pages := 0
	fetched := 0
	docPaths := 0
	docSeen := map[string]bool{}
	bundlesBudget := c.Limits.MaxBundles
	rendersBudget := c.Limits.MaxRendersPerHost
	for len(queue) > 0 && fetched < c.Limits.MaxPagesPerHost {
		current := queue[0]
		queue = queue[1:]
		key := dedupKey(current.url, c.Sigs)
		if visited[key] {
			continue
		}
		visited[key] = true

		// Every fetch attempt spends the host budget, 200s and
		// failures alike: the cap bounds fetches, not only successes.
		fetched++

		if err := throttle.Wait(ctx); err != nil {
			return fmt.Errorf("crawl %s: %w", host, err)
		}
		result, err := c.Client.Get(ctx, current.url)
		if err != nil {
			c.fetchFailed(host, err.Error())
			redirectTarget := ""
			var redirectErr *fetch.CrossHostRedirectError
			if errors.As(err, &redirectErr) {
				redirectTarget = redirectErr.To
			}
			c.Miner.Page(ctx, store.Page{
				Hostname: host, URL: current.url, Error: err.Error(),
				NXDomain:       stagekit.IsDNSAbsence(err),
				RedirectTarget: redirectTarget,
				DenialShape:    extract.ClassifyDenial(0, nil, nil, err.Error(), c.Sigs),
			}, extract.Harvested{})
			if ctx.Err() != nil {
				return ctx.Err()
			}
			continue
		}
		if result.StatusCode != http.StatusOK {
			page := store.Page{
				Hostname: host, URL: current.url, StatusCode: result.StatusCode,
				DenialShape: extract.ClassifyDenial(result.StatusCode, result.Headers, result.Body, "", c.Sigs),
			}
			headersSkipped, cookiesSkipped := c.fillPageHeaders(&page, result.Headers)
			truncated.Headers += headersSkipped
			truncated.Cookies += cookiesSkipped
			c.Miner.Page(ctx, page, extract.Harvested{})
			continue
		}
		bodyHash := extract.HashBody(result.Body)
		// Identical static shells across SPA routes must still reach the
		// renderer, so body-hash dedup applies only when no render will
		// run. Once the per-host budget is spent, duplicates collapse as
		// before while counting as skipped renders, and unique pages stay
		// in the crawl to report their skipped render.
		renderLaneHTML := c.Renderer != nil && c.Limits.MaxRendersPerHost > 0 &&
			fetch.IsHTML(result.ContentType)
		willRender := renderLaneHTML && rendersBudget > 0
		if !willRender && hashes[bodyHash] {
			if renderLaneHTML {
				truncated.Renders++
			}
			continue
		}
		hashes[bodyHash] = true

		page := store.Page{
			Hostname:    host,
			URL:         current.url,
			StatusCode:  result.StatusCode,
			ContentType: result.ContentType,
			BodyHash:    bodyHash,
			DenialShape: extract.ClassifyDenial(result.StatusCode, result.Headers, result.Body, "", c.Sigs),
		}
		headersSkipped, cookiesSkipped := c.fillPageHeaders(&page, result.Headers)
		truncated.Headers += headersSkipped
		truncated.Cookies += cookiesSkipped
		// A same-host redirect lands the response on a terminal URL:
		// resolve relative references against that URL, not the
		// requested one, so the harvest matches the document base.
		baseURL := current.url
		if result.FinalURL != "" {
			baseURL = result.FinalURL
		}
		harvested := extract.Harvested{}
		var techHits []extract.TechHit
		var fieldHits []extract.CustomFieldHit
		var fieldsSkipped int
		if fetch.IsHTML(result.ContentType) {
			harvested, techHits, fieldHits, fieldsSkipped = c.harvestHTML(&page, baseURL, result.Body, result.Headers)
			truncated.Links += harvested.LinksTruncated
			truncated.Forms += harvested.FormsTruncated
			truncated.CustomFields += fieldsSkipped
		}
		paramsSkipped, shapesSkipped := c.fillPageParams(&page, baseURL, harvested.Links)
		truncated.Params += paramsSkipped
		truncated.Shapes += shapesSkipped
		// Cat sightings ride every fetched body, HTML or not. The row
		// is delivered once per page after the render attempt, using
		// the higher count when static and rendered bodies share a
		// name, so UpsertCat's additive count stays honest.
		staticCats := extract.DetectCats(result.Body, c.Sigs, maxCatMatchesPerPage)
		truncated.AssetVersions += c.harvestVersions(ctx, current.url, result.Body, techHits, fieldHits)
		pages++

		// One enqueue path for static and rendered links: same-host
		// gate, dedup against visited and already-seen queue entries,
		// and the depth guard with coverage accounting. Once seen, a
		// link is never queued or counted twice.
		enqueueLink := func(link string) {
			resolved := extract.NormalizeURL(link, current.url)
			if resolved == "" || !extract.SameHost(resolved, host) {
				return
			}
			key := dedupKey(resolved, c.Sigs)
			if visited[key] || seen[key] {
				return
			}
			seen[key] = true
			if current.depth >= c.Limits.MaxDepth {
				truncated.DepthBlocked++
				return
			}
			queue = append(queue, item{url: resolved, depth: current.depth + 1})
		}

		// The headless render lane: the same page re-rendered in a
		// local browser, budgeted per host, feeding the same harvest
		// sequence. The page row is delivered once after the render
		// attempt: the rendered row on success, the static row
		// otherwise.
		finalPage, finalHarvested := page, harvested
		finalCats := staticCats
		if renderLaneHTML {
			finalPage, finalHarvested, finalCats = c.renderPass(ctx, &renderState{
				page: page, static: harvested, staticCats: staticCats,
				budget: &rendersBudget, truncated: &truncated,
			})
		}
		c.Miner.Page(ctx, finalPage, finalHarvested)
		for _, cat := range finalCats {
			c.Miner.Cat(ctx, store.CatRow{
				URL: current.url, Name: cat.Name, Count: cat.Count, Hostname: host,
			})
		}

		// Bundle mining for harvested script URLs. Only a real mining
		// pass counts: a host whose bundle budget ran out reports the
		// URLs it saw, not bundles it never mined.
		for _, bundleURL := range finalHarvested.Bundles {
			if chunksSeen[bundleURL] {
				continue
			}
			chunksSeen[bundleURL] = true
			if bundlesBudget > 0 {
				minedBundles++
			} else {
				truncated.Bundles++
			}
			c.mineBundleTracked(ctx, throttle, host, bundleURL, chunksSeen, &bundlesBudget, &truncated)
		}

		// Doc-path probing on extension-bearing links, capped per host.
		docBudget := c.Limits.MaxDocPaths - docPaths
		if docBudget < 0 {
			docBudget = 0
		}
		probedDocs, skippedDocs := c.probeDocPaths(
			ctx, throttle, host, finalHarvested.Links, docBudget, docSeen)
		docPaths += probedDocs
		truncated.Docs += skippedDocs

		for _, link := range finalHarvested.Links {
			enqueueLink(link)
		}
	}
	truncated.Queued = len(queue)
	if c.Logger != nil {
		c.Logger.Info("crawl done", "host", host, "pages", pages,
			"bundles", minedBundles, "elapsed", time.Since(started))
	}
	stats := CrawlStats{
		Host: host, Pages: pages, Bundles: minedBundles,
		Elapsed: time.Since(started), Truncated: truncated,
	}
	c.reportStats(ctx, stats)
	c.reportTruncation(ctx, host, truncated)
	return nil
}

// reportTruncation raises one warn per host when any budget left
// coverage behind, so the logs tool carries the intel cost of the
// caps instead of burying it in counters.
func (c *Crawler) reportTruncation(ctx context.Context, host string, truncated TruncatedCoverage) {
	if !truncated.any() || c.OnTruncated == nil {
		return
	}
	c.OnTruncated(ctx, host, truncated)
}

// harvestHTML parses an HTML body and fills the page's title, tech
// labels, and custom fields, returning the harvest plus the evidence
// hits. Shared by the static fetch and the rendered DOM so both paths
// run the identical sequence.
func (c *Crawler) harvestHTML(
	page *store.Page, pageURL string, body []byte, headers http.Header,
) (extract.Harvested, []extract.TechHit, []extract.CustomFieldHit, int) {
	doc, parseErr := html.Parse(strings.NewReader(string(body)))
	if parseErr != nil {
		page.Error = fmt.Sprintf("html parse: %v", parseErr)
		return extract.Harvested{}, nil, nil, 0
	}
	harvested := extract.Harvest(doc, pageURL, c.Limits.MaxLinksPerPage, c.Limits.MaxFormsPerPage)
	page.Title = harvested.Title
	var cookieNames []string
	for _, cookie := range page.Cookies {
		cookieNames = append(cookieNames, cookie.Name)
	}
	techHits := extract.DetectTech(body, extract.HeaderLines(headers, 0),
		cookieNames, headers, c.Sigs, c.Limits.MaxTechLabels)
	page.Tech = extract.TechLabels(techHits)
	matchCap := c.Limits.MaxCustomFieldMatches
	if matchCap <= 0 {
		matchCap = c.Limits.MaxCustomFields * 5
	}
	fieldHits, fieldsSkipped := extract.FindCustomFieldsCounted(
		body, c.Sigs, c.Limits.MaxCustomFields, matchCap)
	page.CustomFields = customFieldLabels(fieldHits)
	return harvested, techHits, fieldHits, fieldsSkipped
}

// mergeLabels merges two label sets, static first, capped at max. The
// rendered page delivers the union so static-only body evidence
// survives the render pass.
func mergeLabels(static, rendered []string, max int) []string {
	if len(static) == 0 {
		if max > 0 && len(rendered) > max {
			return rendered[:max]
		}
		return rendered
	}
	merged := make([]string, 0, len(static)+len(rendered))
	seen := map[string]bool{}
	for _, label := range static {
		if !seen[label] {
			seen[label] = true
			merged = append(merged, label)
		}
	}
	for _, label := range rendered {
		if !seen[label] {
			seen[label] = true
			merged = append(merged, label)
		}
	}
	if max > 0 && len(merged) > max {
		merged = merged[:max]
	}
	return merged
}

// mergeForms merges static and rendered forms, static first, without
// duplicates, capped at max (zero means forms are disabled). The
// rendered page carries the union of both harvests under the page cap.
func mergeForms(static, rendered []extract.Form, max int) []extract.Form {
	if max <= 0 {
		return nil
	}
	merged := make([]extract.Form, 0, len(static)+len(rendered))
	seen := map[string]bool{}
	add := func(form extract.Form) {
		key := form.Action + "\x00" + form.Method + "\x00" +
			form.Enctype + "\x00" + strings.Join(form.Fields, "\x00")
		if seen[key] || len(merged) >= max {
			return
		}
		seen[key] = true
		merged = append(merged, form)
	}
	for _, form := range static {
		add(form)
	}
	for _, form := range rendered {
		add(form)
	}
	return merged
}

// mergeURLs merges two URL lists, static first, without duplicates,
// capped at max when positive. The rendered delivery carries the union
// of both harvests.
func mergeURLs(static, rendered []string, max int) []string {
	merged := make([]string, 0, len(static)+len(rendered))
	seen := map[string]bool{}
	for _, urls := range [][]string{static, rendered} {
		for _, rawURL := range urls {
			if rawURL == "" || seen[rawURL] || (max > 0 && len(merged) >= max) {
				continue
			}
			seen[rawURL] = true
			merged = append(merged, rawURL)
		}
	}
	return merged
}

// renderState carries the per-page render context into renderPass so
// the helper reads like the crawl loop's own bookkeeping.
type renderState struct {
	// page is the static row: the rendered row starts as its copy so
	// the transport headers and classification evidence survive.
	page store.Page
	// static is the static harvest: links, bundles, assets, forms, and
	// meta-refresh merge into the rendered delivery so static-only
	// evidence survives.
	static extract.Harvested
	// budget is the per-host render budget, spent before each render.
	budget *int
	// truncated receives the bump when the spent budget leaves a page
	// static-only, so the coverage warn can name the loss.
	truncated *TruncatedCoverage
	// staticCats carries the cat sightings of the static body: a miss
	// delivers them unchanged and a rendered hit merges them by max
	// count with the rendered body's sightings.
	staticCats []extract.CatHit
}

// renderPass renders one page in the headless browser and returns the
// page row, harvest, and cats to deliver: the rendered union on
// success, the static values on any miss. Fail-soft in every direction:
// a render miss keeps the static row, a wall-consistent render is
// discarded with a logged note, and the budget is spent before the
// render runs.
func (c *Crawler) renderPass(
	ctx context.Context, state *renderState,
) (store.Page, extract.Harvested, []extract.CatHit) {
	if *state.budget <= 0 {
		state.truncated.Renders++
		return state.page, state.static, state.staticCats
	}
	*state.budget--

	pageURL := state.page.URL
	host := state.page.Hostname
	result, err := c.Renderer.Render(ctx, pageURL)
	if err != nil {
		if c.OnRenderEvent != nil && ctx.Err() == nil {
			c.OnRenderEvent(ctx, host, "render failed",
				fmt.Sprintf("%s: %v", pageURL, err))
		}
		return state.page, state.static, state.staticCats
	}
	if result.RequestBudgetExhausted {
		state.truncated.RenderRequests++
		if c.OnRenderEvent != nil && ctx.Err() == nil {
			c.OnRenderEvent(ctx, host, "render request budget exhausted",
				fmt.Sprintf("%s: %d requests serviced", pageURL, result.Requests))
		}
	}
	// Cross-host hop: the bridge aborted it and the engine surfaced
	// the target. The static crawl never sees JS-initiated hops, so
	// the render lane is their only witness.
	if result.RedirectedTo != "" && c.OnRedirect != nil {
		c.OnRedirect(ctx, host, result.RedirectedTo)
	}
	if result.Truncated {
		state.truncated.RenderTruncated++
		if c.OnRenderEvent != nil && ctx.Err() == nil {
			c.OnRenderEvent(ctx, host, "render truncated", pageURL)
		}
		return state.page, state.static, state.staticCats
	}
	if result.StatusCode == 0 || len(result.Body) == 0 {
		if c.OnRenderEvent != nil && ctx.Err() == nil {
			reason := result.NavigationError
			if reason == "" {
				reason = fmt.Sprintf("empty render result (status %d)", result.StatusCode)
			}
			c.OnRenderEvent(ctx, host, "render failed",
				fmt.Sprintf("%s: %s", pageURL, reason))
		}
		return state.page, state.static, state.staticCats
	}

	// Wall check on the navigation response: a wall-consistent render
	// is challenge noise, never evidence.
	navResult := fetch.Result{
		URL:         result.URL,
		FinalURL:    result.FinalURL,
		StatusCode:  result.StatusCode,
		ContentType: result.ContentType,
		Body:        result.NavigationBody,
		Headers:     http.Header(result.Headers),
	}
	if catchall.IsWallResult(c.Sigs.WallMarkers, navResult) {
		if c.OnRenderEvent != nil && ctx.Err() == nil {
			c.OnRenderEvent(ctx, host, "render hit wall marker", pageURL)
		}
		return state.page, state.static, state.staticCats
	}
	// Only a 200 HTML navigation replaces the static row: a rendered
	// error or non-HTML answer is not the page, the static crawl's
	// 200-only and HTML-only rules hold across the render lane too.
	if result.StatusCode != http.StatusOK {
		if c.OnRenderEvent != nil && ctx.Err() == nil {
			c.OnRenderEvent(ctx, host, "render failed",
				fmt.Sprintf("%s: status %d", pageURL, result.StatusCode))
		}
		return state.page, state.static, state.staticCats
	}
	if !fetch.IsHTML(result.ContentType) {
		if c.OnRenderEvent != nil && ctx.Err() == nil {
			c.OnRenderEvent(ctx, host, "render failed",
				fmt.Sprintf("%s: non-HTML content type %q", pageURL, result.ContentType))
		}
		return state.page, state.static, state.staticCats
	}

	rendered := state.page
	rendered.Rendered = true
	rendered.StatusCode = result.StatusCode
	rendered.ContentType = result.ContentType
	rendered.Error = ""
	rendered.BodyHash = extract.HashBody(result.Body)
	rendered.DenialShape = extract.ClassifyDenial(
		result.StatusCode, navResult.Headers, navResult.Body, "", c.Sigs)
	headersSkipped, cookiesSkipped := c.fillPageHeaders(&rendered, navResult.Headers)
	state.truncated.Headers += headersSkipped
	state.truncated.Cookies += cookiesSkipped
	// Same-host redirects are followed inside the render bridge, so
	// the browser may have landed on a terminal URL different from the
	// crawled one. Resolve rendered links against the terminal URL so
	// relative references keep the document base the browser saw.
	baseURL := pageURL
	if result.FinalURL != "" {
		baseURL = result.FinalURL
	}
	harvested, techHits, fieldHits, fieldsSkipped := c.harvestHTML(
		&rendered, baseURL, result.Body, navResult.Headers)
	state.truncated.Links += harvested.LinksTruncated
	state.truncated.Forms += harvested.FormsTruncated
	state.truncated.CustomFields += fieldsSkipped
	// The rendered delivery is the union view: static-only tech labels,
	// custom fields, links, bundles, assets, forms, and meta-refresh
	// survive, and blank rendered titles fall back to the static one.
	rendered.Tech = mergeLabels(state.page.Tech, rendered.Tech, c.Limits.MaxTechLabels)
	rendered.CustomFields = mergeLabels(
		state.page.CustomFields, rendered.CustomFields, c.Limits.MaxCustomFields)
	if rendered.Title == "" {
		rendered.Title = state.page.Title
	}
	if harvested.Title == "" {
		harvested.Title = state.page.Title
	}
	// Client-side route mining: the rendered DOM is where the router's
	// state surfaces, so the render pass is the page-body route source.
	routeCap := c.Limits.MaxRoutesPerSource
	if routeCap <= 0 {
		routeCap = extract.RouteCapPerSource
	}
	routes, skippedRoutes := extract.ExtractRoutesCounted(result.Body, c.Sigs, routeCap)
	harvested.Routes = routes
	state.truncated.Routes += skippedRoutes
	harvested.Forms = mergeForms(state.static.Forms, harvested.Forms, c.Limits.MaxFormsPerPage)
	harvested.Links = mergeURLs(state.static.Links, harvested.Links, c.Limits.MaxLinksPerPage)
	harvested.Bundles = mergeURLs(state.static.Bundles, harvested.Bundles, 0)
	harvested.Assets = mergeURLs(state.static.Assets, harvested.Assets, 0)
	if harvested.MetaRefresh == "" {
		harvested.MetaRefresh = state.static.MetaRefresh
	}
	paramsSkipped, shapesSkipped := c.fillPageParams(&rendered, baseURL, harvested.Links)
	state.truncated.Params += paramsSkipped
	state.truncated.Shapes += shapesSkipped
	finalCats := mergeCatCounts(
		state.staticCats, extract.DetectCats(result.Body, c.Sigs, maxCatMatchesPerPage))
	state.truncated.AssetVersions += c.harvestVersions(ctx, pageURL, result.Body, techHits, fieldHits)
	return rendered, harvested, finalCats
}

// mergeCatCounts merges static and rendered cat sightings by name,
// keeping the higher count when both bodies carry the same name. One
// row per name per page keeps UpsertCat's additive count honest.
func mergeCatCounts(static, rendered []extract.CatHit) []extract.CatHit {
	if len(static) == 0 && len(rendered) == 0 {
		return nil
	}
	order := make([]string, 0, len(static)+len(rendered))
	counts := make(map[string]int, len(static)+len(rendered))
	for _, cats := range [][]extract.CatHit{static, rendered} {
		for _, cat := range cats {
			if _, ok := counts[cat.Name]; !ok {
				order = append(order, cat.Name)
			}
			if cat.Count > counts[cat.Name] {
				counts[cat.Name] = cat.Count
			}
		}
	}
	merged := make([]extract.CatHit, 0, len(order))
	for _, name := range order {
		merged = append(merged, extract.CatHit{Name: name, Count: counts[name]})
	}
	return merged
}

// dedupKey strips locale and tracking query parameters from a URL.
// The visited set hangs off the key, so parameter permutations of one
// page collapse to the first fetch. The parameter set is the signature
// dedup_param table; the utm_ prefix rule is hardcoded law.
func dedupKey(rawURL string, sets *signatures.Sets) string {
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.RawQuery == "" {
		return rawURL
	}
	query := parsed.Query()
	changed := false
	for name := range query {
		if isDedupParam(name, sets) {
			query.Del(name)
			changed = true
		}
	}
	if !changed {
		return rawURL
	}
	parsed.RawQuery = query.Encode()
	return parsed.String()
}

func isDedupParam(name string, sets *signatures.Sets) bool {
	lower := strings.ToLower(name)
	if strings.HasPrefix(lower, "utm_") {
		return true
	}
	return sets != nil && sets.DedupParams[lower]
}

// fillPageHeaders populates header, cookie, security-header, and
// cookie-issue evidence from one response.
func (c *Crawler) fillPageHeaders(page *store.Page, headers http.Header) (int, int) {
	page.Headers = extract.ExtractPageHeaders(page.URL, page.Hostname, headers,
		c.Limits.MaxHeaders, c.Limits.MaxHeaderValueBytes)
	page.Cookies = extract.ExtractCookies(page.URL, page.Hostname, headers, c.Limits.MaxCookies)
	page.MissingSecurityHeaders = extract.SecurityHeaderIssues(headers)
	page.CookieIssues = extract.CookieIssues(page.Cookies)
	headerNames := 0
	for name := range headers {
		if !strings.EqualFold(name, "Set-Cookie") {
			headerNames++
		}
	}
	headersSkipped := 0
	if c.Limits.MaxHeaders > 0 && headerNames > c.Limits.MaxHeaders {
		headersSkipped = headerNames - c.Limits.MaxHeaders
	}
	cookieLines := len(headers.Values("Set-Cookie"))
	cookiesSkipped := 0
	if c.Limits.MaxCookies > 0 && cookieLines > c.Limits.MaxCookies {
		cookiesSkipped = cookieLines - c.Limits.MaxCookies
	}
	return headersSkipped, cookiesSkipped
}

// fillPageParams extracts query parameters and ID shapes from the page
// URL and harvested same-host links. Entries already on the page seed
// the seen sets, so a rendered copy carrying the static entries never
// duplicates them or burns the page budget twice.
func (c *Crawler) fillPageParams(page *store.Page, pageURL string, links []string) (int, int) {
	paramsSkipped, shapesSkipped := 0, 0
	seenParams := map[string]bool{}
	seenShapes := map[string]bool{}
	for _, param := range page.Params {
		seenParams[param.Name+"\x00"+param.Location] = true
	}
	for _, shape := range page.IDShapes {
		seenShapes[shape.Shape+"\x00"+shape.Prefix] = true
	}
	addParams := func(rawURL string) {
		for _, hit := range extract.ExtractURLParams(rawURL) {
			key := hit.Name + "\x00" + hit.Location
			if seenParams[key] {
				continue
			}
			if c.Limits.MaxParams > 0 && len(page.Params) >= c.Limits.MaxParams {
				paramsSkipped++
				continue
			}
			seenParams[key] = true
			page.Params = append(page.Params, store.PageParam{
				Name: hit.Name, Location: hit.Location,
				Hostname: page.Hostname, SourceURL: pageURL,
			})
		}
	}
	addShapes := func(text string) {
		for _, hit := range extract.ExtractIDShapes(text) {
			key := hit.Shape + "\x00" + hit.Prefix
			if seenShapes[key] {
				continue
			}
			if c.Limits.MaxIDShapes > 0 && len(page.IDShapes) >= c.Limits.MaxIDShapes {
				shapesSkipped++
				continue
			}
			seenShapes[key] = true
			page.IDShapes = append(page.IDShapes, store.PageIDShape{
				Shape: hit.Shape, Prefix: hit.Prefix,
				Hostname: page.Hostname, SourceURL: pageURL,
			})
		}
	}
	addParams(pageURL)
	addShapes(pageURL)
	for _, link := range links {
		if !extract.SameHost(link, page.Hostname) {
			continue
		}
		addParams(link)
		addShapes(link)
	}
	return paramsSkipped, shapesSkipped
}

// reportStats hands the host summary to the jobs layer when wired;
// nil keeps the crawler usable in tests and tools that skip logging.
func (c *Crawler) reportStats(ctx context.Context, stats CrawlStats) {
	if c.OnStats != nil {
		c.OnStats(ctx, stats)
	}
}

// probeDocPaths fetches extension-bearing links once each and records
// the outcome with SPA-aware classification: an HTML answer on a doc
// path is the SPA shell, not the document. Attribution follows the
// doc's own host - the same endpoint-scope principle bundles obey -
// and DocType classifies from the response Content-Type, falling back
// to the path-derived type only when the header is missing. seen
// carries the doc URLs already considered for this host, so duplicate
// links never re-spend the budget or inflate the skipped count; the
// return values are the probes attempted and the unique candidates
// left unprobed.
func (c *Crawler) probeDocPaths(
	ctx context.Context, throttle crawlPacer, host string, links []string,
	budget int, seen map[string]bool,
) (int, int) {
	if seen == nil {
		seen = map[string]bool{}
	}
	if budget < 0 {
		budget = 0
	}
	probed, skipped := 0, 0
	for i, link := range links {
		docType := extract.DocPathClass(extract.URLPath(link))
		if docType == "" || seen[link] {
			continue
		}
		seen[link] = true
		if probed >= budget {
			skipped++
			continue
		}
		if err := throttle.Wait(ctx); err != nil {
			skipped++
			for _, remaining := range links[i+1:] {
				if extract.DocPathClass(extract.URLPath(remaining)) == "" || seen[remaining] {
					continue
				}
				seen[remaining] = true
				skipped++
			}
			return probed, skipped
		}
		probed++
		docHost := extract.URLHost(link)
		result, err := c.Client.Get(ctx, link)
		if err != nil {
			c.fetchFailed(host, err.Error())
			c.Miner.Doc(ctx, store.Doc{Hostname: docHost, URL: link, DocType: docType})
			continue
		}
		effectiveType := docType
		contentType := fetch.ParseContentType(result.ContentType)
		switch {
		case fetch.IsHTML(contentType):
			effectiveType = "spa-shell"
		case contentType == "":
			// Missing header: keep the path-derived type.
		case extract.DocTypeFromContentType(contentType) != "":
			effectiveType = extract.DocTypeFromContentType(contentType)
		default:
			// A present-but-unmapped Content-Type decides: the answer
			// is not the path's extension, and the path guess would
			// contradict the header. A non-path marker keeps the row
			// honest without inventing a type.
			effectiveType = docTypeNonPath
		}
		c.Miner.Doc(ctx, store.Doc{
			Hostname: docHost, URL: link, DocType: effectiveType,
			StatusCode: result.StatusCode,
		})
	}
	return probed, skipped
}

// docTypeNonPath marks a doc whose Content-Type answered but mapped to
// no known doc type: present evidence wins over the path guess.
const docTypeNonPath = "other"

// defaultBundleBodyBytes caps one bundle fetch when the config carries
// no cap (hardcoded law: the page-body default is too small for
// modern vendor chunks).
const defaultBundleBodyBytes = 16 << 20

// defaultSourceMapBodyBytes caps one external source map fetch when the
// config carries no cap.
const defaultSourceMapBodyBytes = 32 << 20

// mineBundle fetches one bundle, mines it, enqueues discovered chunks
// (depth bounded only by the bundle budget and the seen set), and
// spends the run-wide budget on external source maps.
func (c *Crawler) mineBundle(
	ctx context.Context, throttle crawlPacer, host, bundleURL string, chunksSeen map[string]bool,
	bundlesBudget *int,
) {
	c.mineBundleTracked(ctx, throttle, host, bundleURL, chunksSeen, bundlesBudget, nil)
}

func (c *Crawler) mineBundleTracked(
	ctx context.Context, throttle crawlPacer, host, bundleURL string, chunksSeen map[string]bool,
	bundlesBudget *int, truncated *TruncatedCoverage,
) {
	if err := throttle.Wait(ctx); err != nil {
		return
	}
	if *bundlesBudget <= 0 {
		return
	}
	*bundlesBudget--
	// Attribution follows the bundle's own host: a script harvested
	// from an in-scope page may live on a third-party CDN.
	bundleHost := extract.URLHost(bundleURL)
	bundleCap := c.Limits.BundleBodyMaxBytes
	if bundleCap <= 0 {
		bundleCap = defaultBundleBodyBytes
	}
	result, err := c.Client.GetWithCap(ctx, bundleURL, bundleCap)
	if err != nil {
		c.fetchFailed(host, err.Error())
		c.Miner.Bundle(ctx, bundleURL, bundleHost, nil, 0, false, err.Error())
		c.Miner.SourceMap(ctx, store.SourceMap{BundleURL: bundleURL, Error: err.Error()}, nil)
		return
	}
	c.Miner.Bundle(ctx, bundleURL, bundleHost, result.Body, result.StatusCode, result.Truncated, "")
	if result.StatusCode < 200 || result.StatusCode >= 300 || result.Truncated {
		return
	}
	if c.HostInScope != nil && !c.HostInScope(bundleHost) {
		return
	}

	bundler := extract.DetectBundler(result.Body, c.Sigs)
	if bundler == "" && !strings.HasSuffix(bundleURL, ".js") &&
		!strings.HasSuffix(bundleURL, ".mjs") {
		c.Miner.SourceMapAbsent(ctx, bundleURL)
		return
	}

	// Chunk graph: enqueue discovered chunk files recursively, bounded
	// by the per-host bundle budget and the chunk seen set.
	for _, chunk := range extract.ExtractChunks(result.Body, c.Limits.MaxChunksPerBundle, bundleURL, bundler) {
		if chunksSeen[chunk.URL] || !extract.SameHost(chunk.URL, host) {
			continue
		}
		chunksSeen[chunk.URL] = true
		if *bundlesBudget <= 0 {
			if truncated != nil {
				truncated.Chunks++
			}
			continue
		}
		c.mineBundleTracked(ctx, throttle, host, chunk.URL, chunksSeen, bundlesBudget, truncated)
	}

	// Source maps under the run-wide budget.
	c.mineSourceMapTracked(ctx, throttle, bundleHost, bundleURL, result.Body, truncated)
}

// mapTailBytes is how much of the bundle tail is scanned for the
// sourceMappingURL comment (hardcoded law).
const mapTailBytes = 2048

// mineSourceMap fetches the external source map one bundle tail names,
// under the run-wide budget. The budget claim is a compare-and-swap so
// concurrent lanes cannot overdraw, and it happens after the throttle
// wait: a canceled context never burns a claim.
func (c *Crawler) mineSourceMap(
	ctx context.Context, throttle crawlPacer, bundleHost, bundleURL string, body []byte,
) {
	c.mineSourceMapTracked(ctx, throttle, bundleHost, bundleURL, body, nil)
}

func (c *Crawler) mineSourceMapTracked(
	ctx context.Context, throttle crawlPacer, bundleHost, bundleURL string, body []byte,
	truncated *TruncatedCoverage,
) {
	if len(body) == 0 {
		c.Miner.SourceMapAbsent(ctx, bundleURL)
		return
	}
	tail := body
	if len(tail) > mapTailBytes {
		tail = tail[len(tail)-mapTailBytes:]
	}
	inlinePayload, mapURL, ok := extract.ExtractSourceMapURL(tail)
	if !ok {
		c.Miner.SourceMapAbsent(ctx, bundleURL)
		return
	}

	if inlinePayload != "" {
		sourceCount, contents, err := extract.DecodeSourceMap([]byte(inlinePayload))
		if err != nil {
			c.Miner.SourceMap(ctx, store.SourceMap{
				BundleURL: bundleURL, Error: err.Error(),
			}, nil)
			return
		}
		labels, secretsSkipped := sourceMapSecretLabels(contents, c.Sigs, c.Limits.MaxSecrets)
		if truncated != nil {
			truncated.SourceMapSecrets += secretsSkipped
		}
		c.Miner.SourceMap(ctx, store.SourceMap{
			BundleURL: bundleURL, SourceCount: sourceCount,
			SecretLabels: labels,
		}, []byte(inlinePayload))
		return
	}

	resolved := extract.NormalizeURL(mapURL, bundleURL)
	if resolved == "" || !extract.SameHost(resolved, bundleHost) {
		// The map reference comes from attacker-controlled bundle
		// content: it fetches only from the bundle's own host, never
		// at an arbitrary URL.
		c.Miner.SourceMapAbsent(ctx, bundleURL)
		return
	}
	if err := throttle.Wait(ctx); err != nil {
		return
	}
	for {
		current := c.mapFetchesRemaining.Load()
		if current <= 0 {
			// Budget exhausted, not evidence of absence: a prior
			// run's stored map must survive, so no absent callback fires.
			if truncated != nil {
				truncated.Maps++
			}
			return
		}
		if c.mapFetchesRemaining.CompareAndSwap(current, current-1) {
			break
		}
	}
	mapCap := c.Limits.SourceMapBodyMaxBytes
	if mapCap <= 0 {
		mapCap = defaultSourceMapBodyBytes
	}
	mapResult, err := c.Client.GetWithCap(ctx, resolved, mapCap)
	if err != nil {
		c.Miner.SourceMap(ctx, store.SourceMap{
			BundleURL: bundleURL, MapURL: resolved, Error: err.Error(),
		}, nil)
		return
	}
	if mapResult.Truncated {
		c.Miner.SourceMap(ctx, store.SourceMap{
			BundleURL: bundleURL, MapURL: resolved, StatusCode: mapResult.StatusCode,
			Error: fmt.Sprintf("source map body exceeded %d bytes cap", mapCap),
		}, nil)
		return
	}
	if mapResult.StatusCode < 200 || mapResult.StatusCode >= 300 {
		c.Miner.SourceMap(ctx, store.SourceMap{
			BundleURL: bundleURL, MapURL: resolved, StatusCode: mapResult.StatusCode,
			Error: fmt.Sprintf("source map status %d", mapResult.StatusCode),
		}, nil)
		return
	}
	sourceCount, contents, decodeErr := extract.DecodeSourceMap(mapResult.Body)
	if decodeErr != nil {
		c.Miner.SourceMap(ctx, store.SourceMap{
			BundleURL: bundleURL, MapURL: resolved, StatusCode: mapResult.StatusCode,
			Error: decodeErr.Error(),
		}, nil)
		return
	}
	labels, secretsSkipped := sourceMapSecretLabels(contents, c.Sigs, c.Limits.MaxSecrets)
	if truncated != nil {
		truncated.SourceMapSecrets += secretsSkipped
	}
	c.Miner.SourceMap(ctx, store.SourceMap{
		BundleURL: bundleURL, MapURL: resolved, StatusCode: mapResult.StatusCode,
		SourceCount:  sourceCount,
		SecretLabels: labels,
	}, mapResult.Body)
}

// sourceMapSecretLabels mines secret labels (no previews) over the
// sourcesContent payload and reports how many secret matches the cap
// skipped; labels only are persisted.
func sourceMapSecretLabels(contents []string, sets *signatures.Sets, maxSecrets int) ([]string, int) {
	var labels []string
	seen := map[string]bool{}
	skipped := 0
	for _, content := range contents {
		hits, contentSkipped := extract.FindSecretsCounted([]byte(content), sets, maxSecrets)
		skipped += contentSkipped
		for _, hit := range hits {
			if seen[hit.Label] {
				continue
			}
			seen[hit.Label] = true
			labels = append(labels, hit.Label)
		}
	}
	return labels, skipped
}

// customFieldLabels converts custom field hits to name=value pairs
// for the store.
func customFieldLabels(hits []extract.CustomFieldHit) []string {
	var pairs []string
	for _, hit := range hits {
		pairs = append(pairs, hit.Name+"="+hit.Value)
	}
	return pairs
}

// harvestVersions decomposes the page's tech, custom field, and asset
// URL evidence into tech_versions rows through the Miner seam. The
// custom_fields table keeps every captured value; only decomposable
// evidence continues to the CVE inventory.
func (c *Crawler) harvestVersions(
	ctx context.Context, pageURL string, body []byte,
	techHits []extract.TechHit, fieldHits []extract.CustomFieldHit,
) int {
	aliases := extract.FreeTextAliases(c.Sigs)
	for _, hit := range techHits {
		if hit.Product == "" || hit.Version == "" {
			continue
		}
		c.Miner.TechVersion(ctx, store.TechVersion{
			Product: hit.Product, Version: hit.Version,
			Source: extract.TechVersionSourceTechRegex, SourceURL: pageURL,
		})
	}
	for _, hit := range fieldHits {
		record, ok := extract.DecomposeCustomField(hit.Name, hit.Product, hit.Value, aliases)
		if !ok {
			continue
		}
		c.Miner.TechVersion(ctx, store.TechVersion{
			Product: record.Product, Version: record.Version,
			Source: extract.TechVersionSourceCustomField, SourceURL: pageURL,
		})
	}
	assetVersions, skippedAssetVersions := extract.ExtractAssetVersionsCounted(
		body, c.Sigs, c.Limits.MaxAssetVersions)
	for _, hit := range assetVersions {
		c.Miner.TechVersion(ctx, store.TechVersion{
			Product: hit.Product, Version: hit.Version,
			Source: extract.TechVersionSourceAssetURL, SourceURL: pageURL,
		})
	}
	return skippedAssetVersions
}

// robotsSeeds reads robots.txt Disallow paths and sitemap declarations,
// then pulls sitemap <loc> entries. The sitemap count is capped; the
// loc entries are not, but the per-host fetch cap bounds processing.
func (c *Crawler) robotsSeeds(ctx context.Context, throttle crawlPacer, host, seed string) ([]string, int) {
	if err := throttle.Wait(ctx); err != nil {
		return nil, 0
	}
	result, err := c.Client.Get(ctx, schemeOf(seed)+host+"/robots.txt")
	if err != nil {
		// The robots fetch is the crawl's first request; a tarpitting IP
		// times out here first, so the error feeds the ledger too.
		c.fetchFailed(host, err.Error())
		return nil, 0
	}
	if result.StatusCode != http.StatusOK {
		return nil, 0
	}
	var seeds []string
	sitemaps := 0
	skippedSitemaps := 0
	for _, line := range strings.Split(string(result.Body), "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "Sitemap:"):
			if sitemaps >= c.Limits.MaxSitemaps {
				skippedSitemaps++
				continue
			}
			sitemaps++
			target := strings.TrimSpace(strings.TrimPrefix(line, "Sitemap:"))
			resolved := extract.NormalizeURL(target, seed)
			if resolved == "" || !extract.SameHost(resolved, host) {
				// The robots.txt content is attacker-controlled: a
				// sitemap pointer fetches only from the crawled host.
				continue
			}
			seeds = append(seeds, c.sitemapLocs(ctx, throttle, host, resolved)...)
		case strings.HasPrefix(line, "Disallow:"):
			path := strings.TrimSpace(strings.TrimPrefix(line, "Disallow:"))
			if path != "" && path != "/" && isOnHostPath(path) {
				seeds = append(seeds, schemeOf(seed)+host+path)
			}
		}
	}
	return seeds, skippedSitemaps
}

func (c *Crawler) sitemapLocs(ctx context.Context, throttle crawlPacer, host, sitemapURL string) []string {
	if err := throttle.Wait(ctx); err != nil {
		return nil
	}
	result, err := c.Client.Get(ctx, sitemapURL)
	if err != nil {
		c.fetchFailed(host, err.Error())
		return nil
	}
	if result.StatusCode != http.StatusOK {
		return nil
	}
	doc, err := html.Parse(strings.NewReader(string(result.Body)))
	if err != nil {
		return nil
	}
	var locs []string
	for node := doc; node != nil; node = extract.NextDocumentOrder(node) {
		if node.Type == html.ElementNode && node.Data == "loc" {
			loc := strings.TrimSpace(extract.TextContent(node))
			if locURL := extract.NormalizeURL(loc, sitemapURL); locURL != "" && extract.SameHost(locURL, host) {
				locs = append(locs, locURL)
			}
		}
	}
	return locs
}

// isOnHostPath reports whether a robots.txt path is safe to concatenate
// onto scheme+host: path-shaped, no scheme authority of its own, no
// protocol-relative form.
func isOnHostPath(path string) bool {
	if !strings.HasPrefix(path, "/") {
		return false
	}
	return !strings.Contains(path, "://") && !strings.HasPrefix(path, "//")
}

// schemeOf picks https unless the seed itself declares http.
func schemeOf(seed string) string {
	if strings.HasPrefix(seed, "http://") {
		return "http://"
	}
	return "https://"
}
