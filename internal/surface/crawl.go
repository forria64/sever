package surface

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/net/html"

	"github.com/forria/sever/internal/fetch"
	"github.com/forria/sever/internal/signatures"
	"github.com/forria/sever/internal/store"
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
	MaxAssetVersions      int
	MaxHeaders            int
	MaxHeaderValueBytes   int
	MaxCookies            int
	MaxParams             int
	MaxIDShapes           int
	BundleBodyMaxBytes    int64
	SourceMapBodyMaxBytes int64
	RatePerSecond         float64
	Burst                 int
	Jitter                float64
}

// CrawlStats is the per-host outcome of one crawl.
type CrawlStats struct {
	Host    string
	Pages   int
	Bundles int
	Elapsed time.Duration
}

// maxCatMatchesPerPage bounds one pattern's count per body: a page
// with ten thousand paw emoji is one page, not a denial on the miner.
const maxCatMatchesPerPage = 100

// Miner is the callback set the crawl feeds: the jobs layer supplies
// implementations that write records and run mining passes.
type Miner interface {
	Page(ctx context.Context, page store.Page, harvested Harvested)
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
	// OnStats, when set, is called once per host crawl with the
	// outcome summary.
	OnStats func(ctx context.Context, stats CrawlStats)
	// OnFetchError, when set, fires for every failed fetch attempt
	// (robots, page, doc-probe, bundle, and sitemap) with the crawl
	// host and the error text: the tarpit ledger's per-fetch event
	// source.
	OnFetchError func(host, errorText string)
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

// Crawl runs the BFS over one host starting from the seed URL. Seeds
// from robots.txt and sitemaps merge into the queue first; body-hash
// dedup collapses identical content; each page is tech-fingerprinted
// and mined. Fail-soft per fetch: a dead host is one record.
func (c *Crawler) Crawl(ctx context.Context, host, seed string) error {
	started := time.Now()
	throttle := NewThrottle(c.Limits.RatePerSecond, c.Limits.Burst, c.Limits.Jitter)

	visited := map[string]bool{}
	hashes := map[string]bool{}
	chunksSeen := map[string]bool{}
	type item struct {
		url   string
		depth int
	}
	queue := []item{{url: seed, depth: 0}}

	for _, seedURL := range c.robotsSeeds(ctx, throttle, host, seed) {
		queue = append(queue, item{url: seedURL, depth: 1})
	}

	minedBundles := 0
	pages := 0
	fetched := 0
	docPaths := 0
	bundlesBudget := c.Limits.MaxBundles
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
			c.Miner.Page(ctx, store.Page{
				Hostname: host, URL: current.url, Error: err.Error(),
				DenialShape: ClassifyDenial(0, nil, nil, err.Error(), c.Sigs),
			}, Harvested{})
			if ctx.Err() != nil {
				return ctx.Err()
			}
			continue
		}
		if result.StatusCode != http.StatusOK {
			page := store.Page{
				Hostname: host, URL: current.url, StatusCode: result.StatusCode,
				DenialShape: ClassifyDenial(result.StatusCode, result.Headers, result.Body, "", c.Sigs),
			}
			c.fillPageHeaders(&page, result.Headers)
			c.Miner.Page(ctx, page, Harvested{})
			continue
		}
		bodyHash := HashBody(result.Body)
		if hashes[bodyHash] {
			continue
		}
		hashes[bodyHash] = true

		page := store.Page{
			Hostname:    host,
			URL:         current.url,
			StatusCode:  result.StatusCode,
			ContentType: result.ContentType,
			BodyHash:    bodyHash,
			DenialShape: ClassifyDenial(result.StatusCode, result.Headers, result.Body, "", c.Sigs),
		}
		c.fillPageHeaders(&page, result.Headers)
		harvested := Harvested{}
		var techHits []TechHit
		var fieldHits []CustomFieldHit
		if fetch.IsHTML(result.ContentType) {
			doc, parseErr := html.Parse(strings.NewReader(string(result.Body)))
			if parseErr == nil {
				harvested = Harvest(doc, current.url, c.Limits.MaxLinksPerPage, c.Limits.MaxFormsPerPage)
				page.Title = harvested.Title
				var cookieNames []string
				for _, cookie := range page.Cookies {
					cookieNames = append(cookieNames, cookie.Name)
				}
				techHits = detectTech(result.Body, HeaderLines(result.Headers, 0),
					cookieNames, result.Headers, c.Sigs, c.Limits.MaxTechLabels)
				page.Tech = techLabels(techHits)
				fieldHits = FindCustomFields(result.Body, c.Sigs, c.Limits.MaxCustomFields, c.Limits.MaxCustomFields*5)
				page.CustomFields = customFieldLabels(fieldHits)
			} else {
				page.Error = fmt.Sprintf("html parse: %v", parseErr)
			}
		}
		c.fillPageParams(&page, current.url, harvested.Links)
		c.Miner.Page(ctx, page, harvested)
		// Cat sightings ride every fetched body, HTML or not: the
		// count is per body and the miner accumulates per page.
		for _, cat := range DetectCats(result.Body, c.Sigs, maxCatMatchesPerPage) {
			c.Miner.Cat(ctx, store.CatRow{
				URL: current.url, Name: cat.Name, Count: cat.Count, Hostname: host,
			})
		}
		c.harvestVersions(ctx, current.url, result.Body, techHits, fieldHits)
		pages++

		// Bundle mining for harvested script URLs. Only a real mining
		// pass counts: a host whose bundle budget ran out reports the
		// URLs it saw, not bundles it never mined.
		for _, bundleURL := range harvested.Bundles {
			if chunksSeen[bundleURL] {
				continue
			}
			chunksSeen[bundleURL] = true
			if bundlesBudget > 0 {
				minedBundles++
			}
			c.mineBundle(ctx, throttle, host, bundleURL, chunksSeen, &bundlesBudget)
		}

		// Doc-path probing on extension-bearing links, capped per host.
		docPaths += c.probeDocPaths(ctx, throttle, host, harvested.Links, c.Limits.MaxDocPaths-docPaths)

		if current.depth >= c.Limits.MaxDepth {
			continue
		}
		for _, link := range harvested.Links {
			if visited[dedupKey(link, c.Sigs)] || !SameHost(link, host) {
				continue
			}
			queue = append(queue, item{url: link, depth: current.depth + 1})
		}
	}
	if c.Logger != nil {
		c.Logger.Info("crawl done", "host", host, "pages", pages)
	}
	c.reportStats(ctx, CrawlStats{Host: host, Pages: pages, Bundles: minedBundles, Elapsed: time.Since(started)})
	return nil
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
func (c *Crawler) fillPageHeaders(page *store.Page, headers http.Header) {
	page.Headers = ExtractPageHeaders(page.URL, page.Hostname, headers,
		c.Limits.MaxHeaders, c.Limits.MaxHeaderValueBytes)
	page.Cookies = ExtractCookies(page.URL, page.Hostname, headers, c.Limits.MaxCookies)
	page.MissingSecurityHeaders = SecurityHeaderIssues(headers)
	page.CookieIssues = CookieIssues(page.Cookies)
}

// fillPageParams extracts query parameters and ID shapes from the page
// URL and harvested same-host links.
func (c *Crawler) fillPageParams(page *store.Page, pageURL string, links []string) {
	seenParams := map[string]bool{}
	seenShapes := map[string]bool{}
	addParams := func(rawURL string) {
		for _, hit := range ExtractURLParams(rawURL) {
			key := hit.Name + "\x00" + hit.Location
			if seenParams[key] || (c.Limits.MaxParams > 0 && len(page.Params) >= c.Limits.MaxParams) {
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
		for _, hit := range ExtractIDShapes(text) {
			key := hit.Shape + "\x00" + hit.Prefix
			if seenShapes[key] || (c.Limits.MaxIDShapes > 0 && len(page.IDShapes) >= c.Limits.MaxIDShapes) {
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
		if !SameHost(link, page.Hostname) {
			continue
		}
		addParams(link)
		addShapes(link)
	}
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
// to the path-derived type only when the header is missing.
func (c *Crawler) probeDocPaths(ctx context.Context, throttle *Throttle, host string, links []string, budget int) int {
	probed := 0
	for _, link := range links {
		if probed >= budget {
			break
		}
		docType := DocPathClass(URLPath(link))
		if docType == "" {
			continue
		}
		if err := throttle.Wait(ctx); err != nil {
			return probed
		}
		docHost := URLHost(link)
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
		case DocTypeFromContentType(contentType) != "":
			effectiveType = DocTypeFromContentType(contentType)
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
		probed++
	}
	return probed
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
	ctx context.Context, throttle *Throttle, host, bundleURL string, chunksSeen map[string]bool,
	bundlesBudget *int,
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
	bundleHost := URLHost(bundleURL)
	bundleCap := c.Limits.BundleBodyMaxBytes
	if bundleCap <= 0 {
		bundleCap = defaultBundleBodyBytes
	}
	result, err := c.Client.GetWithCap(ctx, bundleURL, bundleCap)
	if err != nil {
		c.fetchFailed(host, err.Error())
		c.Miner.Bundle(ctx, bundleURL, bundleHost, nil, 0, false, err.Error())
		c.Miner.SourceMapAbsent(ctx, bundleURL)
		return
	}
	c.Miner.Bundle(ctx, bundleURL, bundleHost, result.Body, result.StatusCode, result.Truncated, "")

	bundler := DetectBundler(result.Body, c.Sigs)
	if bundler == "" && !strings.HasSuffix(bundleURL, ".js") &&
		!strings.HasSuffix(bundleURL, ".mjs") {
		c.Miner.SourceMapAbsent(ctx, bundleURL)
		return
	}

	// Chunk graph: enqueue discovered chunk files recursively, bounded
	// by the per-host bundle budget and the chunk seen set.
	for _, chunk := range ExtractChunks(result.Body, c.Limits.MaxChunksPerBundle, bundleURL, bundler) {
		if chunksSeen[chunk.URL] || !SameHost(chunk.URL, host) {
			continue
		}
		chunksSeen[chunk.URL] = true
		c.mineBundle(ctx, throttle, host, chunk.URL, chunksSeen, bundlesBudget)
	}

	// Source maps under the run-wide budget.
	c.mineSourceMap(ctx, throttle, bundleHost, bundleURL, result.Body)
}

// mapTailBytes is how much of the bundle tail is scanned for the
// sourceMappingURL comment (hardcoded law).
const mapTailBytes = 2048

// mineSourceMap fetches the external source map one bundle tail names,
// under the run-wide budget. The budget claim is a compare-and-swap so
// concurrent lanes cannot overdraw, and it happens after the throttle
// wait: a canceled context never burns a claim.
func (c *Crawler) mineSourceMap(
	ctx context.Context, throttle *Throttle, bundleHost, bundleURL string, body []byte,
) {
	if len(body) == 0 {
		c.Miner.SourceMapAbsent(ctx, bundleURL)
		return
	}
	tail := body
	if len(tail) > mapTailBytes {
		tail = tail[len(tail)-mapTailBytes:]
	}
	inlinePayload, mapURL, ok := ExtractSourceMapURL(tail)
	if !ok {
		c.Miner.SourceMapAbsent(ctx, bundleURL)
		return
	}

	if inlinePayload != "" {
		sourceCount, contents, err := DecodeSourceMap([]byte(inlinePayload))
		if err != nil {
			c.Miner.SourceMap(ctx, store.SourceMap{
				BundleURL: bundleURL, Error: err.Error(),
			}, nil)
			return
		}
		c.Miner.SourceMap(ctx, store.SourceMap{
			BundleURL: bundleURL, SourceCount: sourceCount,
			SecretLabels: sourceMapSecretLabels(contents, c.Sigs, c.Limits.MaxSecrets),
		}, []byte(inlinePayload))
		return
	}

	resolved := NormalizeURL(mapURL, bundleURL)
	if resolved == "" || !SameHost(resolved, bundleHost) {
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
			// run's stored map must survive, so no callback fires.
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
	sourceCount, contents, decodeErr := DecodeSourceMap(mapResult.Body)
	if decodeErr != nil {
		c.Miner.SourceMap(ctx, store.SourceMap{
			BundleURL: bundleURL, MapURL: resolved, StatusCode: mapResult.StatusCode,
			Error: decodeErr.Error(),
		}, nil)
		return
	}
	c.Miner.SourceMap(ctx, store.SourceMap{
		BundleURL: bundleURL, MapURL: resolved, StatusCode: mapResult.StatusCode,
		SourceCount:  sourceCount,
		SecretLabels: sourceMapSecretLabels(contents, c.Sigs, c.Limits.MaxSecrets),
	}, mapResult.Body)
}

// sourceMapSecretLabels mines secret labels (no previews) over the
// sourcesContent payload; labels only are persisted.
func sourceMapSecretLabels(contents []string, sets *signatures.Sets, maxSecrets int) []string {
	var labels []string
	seen := map[string]bool{}
	for _, content := range contents {
		for _, hit := range FindSecrets([]byte(content), sets, maxSecrets) {
			if seen[hit.Label] {
				continue
			}
			seen[hit.Label] = true
			labels = append(labels, hit.Label)
		}
	}
	return labels
}

// customFieldLabels converts custom field hits to name=value pairs
// for the store.
func customFieldLabels(hits []CustomFieldHit) []string {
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
	techHits []TechHit, fieldHits []CustomFieldHit,
) {
	aliases := freeTextAliases(c.Sigs)
	for _, hit := range techHits {
		if hit.Product == "" || hit.Version == "" {
			continue
		}
		c.Miner.TechVersion(ctx, store.TechVersion{
			Product: hit.Product, Version: hit.Version,
			Source: TechVersionSourceTechRegex, SourceURL: pageURL,
		})
	}
	for _, hit := range fieldHits {
		record, ok := DecomposeCustomField(hit.Name, hit.Product, hit.Value, aliases)
		if !ok {
			continue
		}
		c.Miner.TechVersion(ctx, store.TechVersion{
			Product: record.Product, Version: record.Version,
			Source: TechVersionSourceCustomField, SourceURL: pageURL,
		})
	}
	for _, hit := range ExtractAssetVersions(body, c.Sigs, c.Limits.MaxAssetVersions) {
		c.Miner.TechVersion(ctx, store.TechVersion{
			Product: hit.Product, Version: hit.Version,
			Source: TechVersionSourceAssetURL, SourceURL: pageURL,
		})
	}
}

// robotsSeeds reads robots.txt Disallow paths and sitemap declarations,
// then pulls sitemap <loc> entries. The sitemap count is capped; the
// loc entries are not, but the per-host fetch cap bounds processing.
func (c *Crawler) robotsSeeds(ctx context.Context, throttle *Throttle, host, seed string) []string {
	if err := throttle.Wait(ctx); err != nil {
		return nil
	}
	result, err := c.Client.Get(ctx, schemeOf(seed)+host+"/robots.txt")
	if err != nil {
		// The robots fetch is the crawl's first request; a tarpitting IP
		// times out here first, so the error feeds the ledger too.
		c.fetchFailed(host, err.Error())
		return nil
	}
	if result.StatusCode != http.StatusOK {
		return nil
	}
	var seeds []string
	sitemaps := 0
	for _, line := range strings.Split(string(result.Body), "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "Sitemap:") && sitemaps < c.Limits.MaxSitemaps:
			sitemaps++
			target := strings.TrimSpace(strings.TrimPrefix(line, "Sitemap:"))
			resolved := NormalizeURL(target, seed)
			if resolved == "" || !SameHost(resolved, host) {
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
	return seeds
}

func (c *Crawler) sitemapLocs(ctx context.Context, throttle *Throttle, host, sitemapURL string) []string {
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
	for node := doc; node != nil; node = nextDocumentOrder(node) {
		if node.Type == html.ElementNode && node.Data == "loc" {
			loc := strings.TrimSpace(textContent(node))
			if locURL := NormalizeURL(loc, sitemapURL); locURL != "" && SameHost(locURL, host) {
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
