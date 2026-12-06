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
	MaxDepth           int
	MaxPagesPerHost    int
	MaxLinksPerPage    int
	MaxFormsPerPage    int
	MaxBundles         int
	MaxSitemaps        int
	MaxChunksPerBundle int
	MaxTechLabels      int
	MaxDocPaths        int
	MaxSecrets         int
	MaxCustomFields    int
	MaxAssetVersions   int
	BundleBodyMaxBytes int64
	RatePerSecond      float64
	Burst              int
	Jitter             float64
}

// CrawlStats is the per-host outcome of one crawl or light-tier pass.
type CrawlStats struct {
	Host      string
	Pages     int
	Bundles   int
	Elapsed   time.Duration
	LightTier bool
}

// Miner is the callback set the crawl feeds: the jobs layer supplies
// implementations that write records and run mining passes.
type Miner interface {
	Page(ctx context.Context, page store.Page, harvested Harvested)
	Bundle(ctx context.Context, bundleURL, bundleHost string, body []byte, status int, fetchErr string)
	SourceMap(ctx context.Context, record store.SourceMap)
	Doc(ctx context.Context, record store.Doc)
	TechVersion(ctx context.Context, record store.TechVersion)
}

// Crawler is the per-host BFS engine.
type Crawler struct {
	Client *fetch.Client
	Sigs   *signatures.Sets
	Limits Limits
	Miner  Miner
	Logger *slog.Logger
	// OnStats, when set, is called once per host crawl (full or
	// light tier) with the outcome summary.
	OnStats func(ctx context.Context, stats CrawlStats)
	// mapFetchesRemaining is the run-wide source-map fetch budget.
	// Shared by concurrent crawl lanes, so it is atomic.
	mapFetchesRemaining atomic.Int64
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
		key := dedupKey(current.url)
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
			c.Miner.Page(ctx, store.Page{
				Hostname: host, URL: current.url, Error: err.Error(),
			}, Harvested{})
			if ctx.Err() != nil {
				return ctx.Err()
			}
			continue
		}
		if result.StatusCode != http.StatusOK {
			c.Miner.Page(ctx, store.Page{
				Hostname: host, URL: current.url, StatusCode: result.StatusCode,
			}, Harvested{})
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
		}
		harvested := Harvested{}
		var techHits []TechHit
		var fieldHits []CustomFieldHit
		if fetch.IsHTML(result.ContentType) {
			doc, parseErr := html.Parse(strings.NewReader(string(result.Body)))
			if parseErr == nil {
				harvested = Harvest(doc, current.url, c.Limits.MaxLinksPerPage, c.Limits.MaxFormsPerPage)
				page.Title = harvested.Title
				techHits = detectTech(result.Body, nil, c.Sigs, c.Limits.MaxTechLabels)
				page.Tech = techLabels(techHits)
				fieldHits = FindCustomFields(result.Body, c.Sigs, c.Limits.MaxCustomFields, c.Limits.MaxCustomFields*5)
				page.CustomFields = customFieldLabels(fieldHits)
			} else {
				page.Error = fmt.Sprintf("html parse: %v", parseErr)
			}
		}
		c.Miner.Page(ctx, page, harvested)
		c.harvestVersions(ctx, current.url, result.Body, techHits, fieldHits)
		pages++

		// Bundle mining for harvested script URLs.
		for _, bundleURL := range harvested.Bundles {
			if !chunksSeen[bundleURL] {
				chunksSeen[bundleURL] = true
				minedBundles++
				c.mineBundle(ctx, throttle, host, bundleURL, chunksSeen, &bundlesBudget)
			}
		}

		// Doc-path probing on extension-bearing links, capped per host.
		docPaths += c.probeDocPaths(ctx, throttle, host, harvested.Links, c.Limits.MaxDocPaths-docPaths)

		if current.depth >= c.Limits.MaxDepth {
			continue
		}
		for _, link := range harvested.Links {
			if visited[dedupKey(link)] || !SameHost(link, host) {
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

// dedupQueryParams are the query parameters excluded from the crawl
// dedup key: locale switchers and tracking tags produce real fetches
// whose content duplicates the canonical page.
var dedupQueryParams = map[string]bool{
	"cmplz_region_redirect": true,
	"fbclid":                true,
	"gclid":                 true,
	"lang":                  true,
	"locale":                true,
}

// dedupKey strips locale and tracking query parameters from a URL.
// The visited set hangs off the key, so parameter permutations of one
// page collapse to the first fetch.
func dedupKey(rawURL string) string {
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.RawQuery == "" {
		return rawURL
	}
	query := parsed.Query()
	changed := false
	for name := range query {
		if isDedupParam(name) {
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

func isDedupParam(name string) bool {
	lower := strings.ToLower(name)
	if strings.HasPrefix(lower, "utm_") {
		return true
	}
	return dedupQueryParams[lower]
}

// CrawlSeed is the light tier: platform-classified hosts get the seed
// page plus bundle mining only - no link following, no forms, no doc
// paths.
func (c *Crawler) CrawlSeed(ctx context.Context, host, seed string) error {
	started := time.Now()
	throttle := NewThrottle(c.Limits.RatePerSecond, c.Limits.Burst, c.Limits.Jitter)
	if err := throttle.Wait(ctx); err != nil {
		return err
	}
	result, err := c.Client.Get(ctx, seed)
	if err != nil {
		c.Miner.Page(ctx, store.Page{
			Hostname: host, URL: seed, Error: err.Error(),
		}, Harvested{})
		return nil
	}
	page := store.Page{
		Hostname:    host,
		URL:         seed,
		StatusCode:  result.StatusCode,
		ContentType: result.ContentType,
		BodyHash:    HashBody(result.Body),
	}
	harvested := Harvested{}
	var techHits []TechHit
	var fieldHits []CustomFieldHit
	if fetch.IsHTML(result.ContentType) {
		if doc, parseErr := html.Parse(strings.NewReader(string(result.Body))); parseErr == nil {
			harvested = Harvest(doc, seed, 0, 0)
			page.Title = harvested.Title
			techHits = detectTech(result.Body, nil, c.Sigs, c.Limits.MaxTechLabels)
			page.Tech = techLabels(techHits)
			fieldHits = FindCustomFields(result.Body, c.Sigs, c.Limits.MaxCustomFields, c.Limits.MaxCustomFields*5)
			page.CustomFields = customFieldLabels(fieldHits)
		}
	}
	c.Miner.Page(ctx, page, harvested)
	c.harvestVersions(ctx, seed, result.Body, techHits, fieldHits)
	chunksSeen := map[string]bool{}
	bundlesBudget := c.Limits.MaxBundles
	minedBundles := 0
	for _, bundleURL := range harvested.Bundles {
		if !chunksSeen[bundleURL] {
			chunksSeen[bundleURL] = true
			minedBundles++
			c.mineBundle(ctx, throttle, host, bundleURL, chunksSeen, &bundlesBudget)
		}
	}
	if c.Logger != nil {
		c.Logger.Info("light-tier crawl done", "host", host)
	}
	c.reportStats(ctx, CrawlStats{
		Host: host, Pages: 1, Bundles: minedBundles, Elapsed: time.Since(started), LightTier: true,
	})
	return nil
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
		default:
			if named := DocTypeFromContentType(contentType); named != "" {
				effectiveType = named
			}
		}
		c.Miner.Doc(ctx, store.Doc{
			Hostname: docHost, URL: link, DocType: effectiveType,
			StatusCode: result.StatusCode,
		})
		probed++
	}
	return probed
}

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
		bundleCap = 16 << 20
	}
	result, err := c.Client.GetWithCap(ctx, bundleURL, bundleCap)
	if err != nil {
		c.Miner.Bundle(ctx, bundleURL, bundleHost, nil, 0, err.Error())
		return
	}
	c.Miner.Bundle(ctx, bundleURL, bundleHost, result.Body, result.StatusCode, "")

	bundler := DetectBundler(result.Body)
	if bundler == "" && !strings.HasSuffix(bundleURL, ".js") &&
		!strings.HasSuffix(bundleURL, ".mjs") {
		return
	}

	// Chunk graph: enqueue discovered chunk files one level deep.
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
		return
	}
	tail := body
	if len(tail) > mapTailBytes {
		tail = tail[len(tail)-mapTailBytes:]
	}
	inlinePayload, mapURL, ok := ExtractSourceMapURL(tail)
	if !ok {
		return
	}

	if inlinePayload != "" {
		sourceCount, contents, err := DecodeSourceMap([]byte(inlinePayload))
		errNote := ""
		if err != nil {
			errNote = err.Error()
		}
		c.Miner.SourceMap(ctx, store.SourceMap{
			BundleURL: bundleURL, SourceCount: sourceCount,
			SecretLabels: sourceMapSecretLabels(contents, c.Sigs, c.Limits.MaxSecrets), Error: errNote,
		})
		return
	}

	resolved := NormalizeURL(mapURL, bundleURL)
	if resolved == "" || !SameHost(resolved, bundleHost) {
		// The map reference comes from attacker-controlled bundle
		// content: it fetches only from the bundle's own host, never
		// at an arbitrary URL.
		return
	}
	if err := throttle.Wait(ctx); err != nil {
		return
	}
	for {
		current := c.mapFetchesRemaining.Load()
		if current <= 0 {
			return
		}
		if c.mapFetchesRemaining.CompareAndSwap(current, current-1) {
			break
		}
	}
	mapResult, err := c.Client.Get(ctx, resolved)
	if err != nil {
		c.Miner.SourceMap(ctx, store.SourceMap{
			BundleURL: bundleURL, MapURL: resolved, Error: err.Error(),
		})
		return
	}
	sourceCount, contents, decodeErr := DecodeSourceMap(mapResult.Body)
	errNote := ""
	if decodeErr != nil {
		errNote = decodeErr.Error()
	}
	c.Miner.SourceMap(ctx, store.SourceMap{
		BundleURL: bundleURL, MapURL: resolved, StatusCode: mapResult.StatusCode,
		SourceCount:  sourceCount,
		SecretLabels: sourceMapSecretLabels(contents, c.Sigs, c.Limits.MaxSecrets), Error: errNote,
	})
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
	if err != nil || result.StatusCode != http.StatusOK {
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
	if err != nil || result.StatusCode != http.StatusOK {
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
