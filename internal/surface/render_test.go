package surface

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/forria64/sever/internal/extract"
	"github.com/forria64/sever/internal/fetch"
	"github.com/forria64/sever/internal/render"
	"github.com/forria64/sever/internal/signatures"
	"github.com/forria64/sever/internal/store"
)

// renderMiner records page deliveries, their harvests, cat rows,
// bundle fetches, and doc probes so the render-pass tests can inspect
// the crawl's outputs.
type renderMiner struct {
	mu       sync.Mutex
	pages    []store.Page
	harvests []extract.Harvested
	cats     []store.CatRow
	bundles  []string
	docs     []store.Doc
}

func (m *renderMiner) Page(_ context.Context, page store.Page, harvested extract.Harvested) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pages = append(m.pages, page)
	m.harvests = append(m.harvests, harvested)
}
func (m *renderMiner) Bundle(_ context.Context, bundleURL, _ string, _ []byte, _ int, _ bool, _ string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.bundles = append(m.bundles, bundleURL)
}
func (m *renderMiner) SourceMap(_ context.Context, _ store.SourceMap, _ []byte) {}
func (m *renderMiner) SourceMapAbsent(_ context.Context, _ string)              {}
func (m *renderMiner) TechVersion(_ context.Context, _ store.TechVersion)       {}
func (m *renderMiner) Doc(_ context.Context, record store.Doc) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.docs = append(m.docs, record)
}
func (m *renderMiner) Cat(_ context.Context, row store.CatRow) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.cats = append(m.cats, row)
}

// stubRenderer is the test double for render.Renderer: it serves a
// fixed body per URL and records the URLs it was asked to render.
type stubRenderer struct {
	mu      sync.Mutex
	bodies  map[string]render.Result
	errs    map[string]error
	loads   []string
	loadErr error
}

func (s *stubRenderer) Render(_ context.Context, url string) (render.Result, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.loads = append(s.loads, url)
	if s.loadErr != nil {
		return render.Result{URL: url}, s.loadErr
	}
	if err, ok := s.errs[url]; ok {
		return render.Result{URL: url}, err
	}
	result, ok := s.bodies[url]
	if !ok {
		return render.Result{URL: url}, nil
	}
	return result, nil
}

// TestRenderPassFeedsHarvestAndEnqueues pins the render seam: one page
// row is delivered with rendered=true and the rendered title, a
// static-only form survives the merge, and links that exist only in
// the rendered DOM enter the crawl queue.
func TestRenderPassFeedsHarvestAndEnqueues(t *testing.T) {
	staticBody := `<html><head><title>static shell</title></head><body>shell` +
		`<form action="/static-login" method="post"><input name="user"></form>` +
		`</body></html>`
	renderedBody := `<html><head><title>rendered app</title></head><body>` +
		`<a href="/client-route">nav</a></body></html>`

	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		switch r.URL.Path {
		case "/":
			_, _ = w.Write([]byte(staticBody))
		case "/client-route":
			_, _ = w.Write([]byte(`<html><head><title>client route</title></head><body>leaf</body></html>`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer target.Close()

	miner := &renderMiner{}
	fake := &stubRenderer{bodies: map[string]render.Result{
		target.URL + "/": {
			URL:         target.URL + "/",
			StatusCode:  200,
			ContentType: "text/html",
			Body:        []byte(renderedBody),
		},
	}}
	client := fetch.New(fetch.Config{Timeout: 5 * time.Second, MaxBodyBytes: 1 << 20})
	crawler := NewCrawler(client, &signatures.Sets{}, Limits{
		MaxDepth: 2, MaxPagesPerHost: 5, MaxLinksPerPage: 10,
		MaxFormsPerPage: 5, MaxTechLabels: 50,
		RatePerSecond: 100, Burst: 10, MaxRendersPerHost: 5,
	}, miner, nil, 0)
	crawler.Renderer = fake

	host := extract.URLHost(target.URL)
	if err := crawler.Crawl(context.Background(), host, target.URL+"/"); err != nil {
		t.Fatalf("Crawl: %v", err)
	}

	if len(fake.loads) == 0 || fake.loads[0] != target.URL+"/" {
		t.Fatalf("root page was not rendered: %v", fake.loads)
	}

	rootRows := 0
	rootIndex := -1
	var renderedRow *store.Page
	for i := range miner.pages {
		if miner.pages[i].URL == target.URL+"/" {
			rootRows++
			rootIndex = i
			renderedRow = &miner.pages[i]
		}
	}
	if rootRows != 1 {
		t.Fatalf("page row delivered %d times, want once", rootRows)
	}
	if renderedRow == nil || !renderedRow.Rendered {
		t.Fatalf("rendered row missing or static: %+v", renderedRow)
	}
	if renderedRow.Title != "rendered app" {
		t.Fatalf("rendered title %q, want the rendered DOM's title", renderedRow.Title)
	}
	if want := extract.HashBody([]byte(renderedBody)); renderedRow.BodyHash != want {
		t.Fatalf("rendered body hash %q, want %q", renderedRow.BodyHash, want)
	}
	staticForm := false
	for _, form := range miner.harvests[rootIndex].Forms {
		if strings.HasSuffix(form.Action, "/static-login") {
			staticForm = true
		}
	}
	if !staticForm {
		t.Fatalf("static-only form lost from the rendered delivery: %+v",
			miner.harvests[rootIndex].Forms)
	}

	// The client-route link existed only in the rendered DOM; the crawl
	// must have fetched and delivered it.
	clientRow := false
	for _, page := range miner.pages {
		if strings.HasSuffix(page.URL, "/client-route") {
			clientRow = true
		}
	}
	if !clientRow {
		t.Fatalf("rendered-only link never crawled: pages %+v", miner.pages)
	}
}

// TestRenderPassRendersIdenticalStaticShells pins the SPA-shell
// contract: routes sharing one static shell still reach the renderer
// instead of collapsing under body-hash dedup.
func TestRenderPassRendersIdenticalStaticShells(t *testing.T) {
	staticBody := `<html><head><title>spa shell</title></head><body>` +
		`<div id="root"></div><a href="/dashboard">dashboard</a></body></html>`
	renderedHome := `<html><head><title>Home</title></head><body>home view</body></html>`
	renderedDashboard := `<html><head><title>Dashboard</title></head><body>dash view</body></html>`

	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = io.WriteString(w, staticBody)
	}))
	defer target.Close()

	miner := &renderMiner{}
	fake := &stubRenderer{bodies: map[string]render.Result{
		target.URL + "/": {
			URL: target.URL + "/", StatusCode: 200,
			ContentType: "text/html", Body: []byte(renderedHome),
		},
		target.URL + "/dashboard": {
			URL: target.URL + "/dashboard", StatusCode: 200,
			ContentType: "text/html", Body: []byte(renderedDashboard),
		},
	}}
	client := fetch.New(fetch.Config{Timeout: 5 * time.Second, MaxBodyBytes: 1 << 20})
	crawler := NewCrawler(client, &signatures.Sets{}, Limits{
		MaxDepth: 1, MaxPagesPerHost: 5, MaxLinksPerPage: 10,
		RatePerSecond: 100, Burst: 10, MaxRendersPerHost: 5,
	}, miner, nil, 0)
	crawler.Renderer = fake

	if err := crawler.Crawl(context.Background(), extract.URLHost(target.URL), target.URL+"/"); err != nil {
		t.Fatalf("Crawl: %v", err)
	}

	var dashboard *store.Page
	for i := range miner.pages {
		if strings.HasSuffix(miner.pages[i].URL, "/dashboard") {
			dashboard = &miner.pages[i]
		}
	}
	if dashboard == nil || !dashboard.Rendered || dashboard.Title != "Dashboard" {
		t.Fatalf("dashboard row = %+v, want a rendered row with the rendered title", dashboard)
	}
	if want := extract.HashBody([]byte(renderedDashboard)); dashboard.BodyHash != want {
		t.Fatalf("dashboard hash %q, want %q", dashboard.BodyHash, want)
	}
}

// TestRenderPassRenderedAssetsFeedBundleMiningAndDocProbe pins the
// rendered union: static and rendered script URLs are both mined, and
// a rendered-only document link reaches the doc probe.
func TestRenderPassRenderedAssetsFeedBundleMiningAndDocProbe(t *testing.T) {
	staticBody := `<html><head><title>static shell</title></head><body>` +
		`<script src="/static.js"></script></body></html>`
	renderedBody := `<html><head><title>rendered app</title></head><body>` +
		`<script src="/rendered.js"></script>` +
		`<a href="/rendered.pdf">report</a></body></html>`

	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html")
			_, _ = io.WriteString(w, staticBody)
		case "/static.js", "/rendered.js":
			w.Header().Set("Content-Type", "application/javascript")
			_, _ = io.WriteString(w, `console.log("bundle")`)
		case "/rendered.pdf":
			w.Header().Set("Content-Type", "application/pdf")
			_, _ = io.WriteString(w, "%PDF-1.4 fake")
		default:
			http.NotFound(w, r)
		}
	}))
	defer target.Close()

	miner := &renderMiner{}
	fake := &stubRenderer{bodies: map[string]render.Result{
		target.URL + "/": {
			URL: target.URL + "/", StatusCode: 200,
			ContentType: "text/html", Body: []byte(renderedBody),
		},
	}}
	client := fetch.New(fetch.Config{Timeout: 5 * time.Second, MaxBodyBytes: 1 << 20})
	crawler := NewCrawler(client, &signatures.Sets{}, Limits{
		MaxDepth: 1, MaxPagesPerHost: 5, MaxLinksPerPage: 10,
		MaxBundles: 5, MaxDocPaths: 5, RatePerSecond: 100, Burst: 10,
		MaxRendersPerHost: 5,
	}, miner, nil, 0)
	crawler.Renderer = fake

	if err := crawler.Crawl(context.Background(), extract.URLHost(target.URL), target.URL+"/"); err != nil {
		t.Fatalf("Crawl: %v", err)
	}

	mined := map[string]bool{}
	for _, bundleURL := range miner.bundles {
		mined[bundleURL] = true
	}
	for _, want := range []string{target.URL + "/static.js", target.URL + "/rendered.js"} {
		if !mined[want] {
			t.Fatalf("bundle %s not mined: %v", want, miner.bundles)
		}
	}
	probed := false
	for _, doc := range miner.docs {
		if doc.URL == target.URL+"/rendered.pdf" && doc.DocType == "pdf" {
			probed = true
		}
	}
	if !probed {
		t.Fatalf("rendered-only doc link not probed: %+v", miner.docs)
	}
}

// TestRenderPassMergesStaticEvidence pins the union rule: the
// rendered row carries tech labels and custom fields present only in
// the static body, and a blank rendered title falls back to the
// static one.
func TestRenderPassMergesStaticEvidence(t *testing.T) {
	// "wp-content" trips the shipped wordpress tech literal; the
	// rendered body carries its own marker and custom field.
	staticBody := `<html><head><title>static shell</title>` +
		`<meta name="generator" content="StaticCMS 1.0.0"></head>` +
		`<body>wp-content</body></html>`
	renderedBody := `<html><head>` +
		`<meta name="generator" content="RenderedCMS 2.0.0"></head>` +
		`<body>__NUXT_DATA__</body></html>`

	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = io.WriteString(w, staticBody)
	}))
	defer target.Close()

	miner := &renderMiner{}
	fake := &stubRenderer{bodies: map[string]render.Result{
		target.URL + "/": {
			URL: target.URL + "/", StatusCode: 200,
			ContentType: "text/html", Body: []byte(renderedBody),
		},
	}}
	client := fetch.New(fetch.Config{Timeout: 5 * time.Second, MaxBodyBytes: 1 << 20})
	crawler := NewCrawler(client, loadTestSets(t), Limits{
		MaxDepth: 1, MaxPagesPerHost: 3, MaxLinksPerPage: 10,
		MaxTechLabels: 50, MaxCustomFields: 20,
		RatePerSecond: 100, Burst: 10, MaxRendersPerHost: 5,
	}, miner, nil, 0)
	crawler.Renderer = fake

	if err := crawler.Crawl(context.Background(), extract.URLHost(target.URL), target.URL+"/"); err != nil {
		t.Fatalf("Crawl: %v", err)
	}

	var renderedRow *store.Page
	for i := range miner.pages {
		if miner.pages[i].Rendered {
			renderedRow = &miner.pages[i]
		}
	}
	if renderedRow == nil {
		t.Fatal("rendered row missing")
	}
	// The rendered body carries no title: the static one survives.
	if renderedRow.Title != "static shell" {
		t.Fatalf("rendered title %q, want the static fallback", renderedRow.Title)
	}
	// A static-only tech label survives the rendered delivery.
	foundStatic := false
	for _, label := range renderedRow.Tech {
		if strings.Contains(strings.ToLower(label), "wordpress") {
			foundStatic = true
		}
	}
	if !foundStatic {
		t.Fatalf("static-only tech label lost: %v", renderedRow.Tech)
	}
	fields := strings.Join(renderedRow.CustomFields, "|")
	if !strings.Contains(fields, "generator_pattern=StaticCMS 1.0.0") {
		t.Fatalf("static-only custom field lost: %v", renderedRow.CustomFields)
	}
	if !strings.Contains(fields, "generator_pattern=RenderedCMS 2.0.0") {
		t.Fatalf("rendered custom field lost: %v", renderedRow.CustomFields)
	}
}

// TestRenderPassClassifiesRenderedResponseMetadata pins the response
// metadata refresh: headers, cookies, content type, status, and
// security-header classification come from the rendered navigation
// response rather than the static shell.
func TestRenderPassClassifiesRenderedResponseMetadata(t *testing.T) {
	const pageURL = "https://example.com/"
	fake := &stubRenderer{bodies: map[string]render.Result{
		pageURL: {
			URL:         pageURL,
			StatusCode:  http.StatusOK,
			ContentType: "text/html",
			Headers: map[string][]string{
				"Content-Type":            {"text/html"},
				"X-Rendered":              {"yes"},
				"Content-Security-Policy": {"default-src 'none'"},
				"Set-Cookie":              {"session=abc; Path=/; HttpOnly; Secure; SameSite=Lax"},
			},
			Body: []byte(`<html><body>rendered</body></html>`),
		},
	}}
	client := fetch.New(fetch.Config{Timeout: 5 * time.Second, MaxBodyBytes: 1 << 20})
	miner := &renderMiner{}
	crawler := NewCrawler(client, &signatures.Sets{}, Limits{
		MaxHeaders: 20, MaxHeaderValueBytes: 1024, MaxCookies: 10,
		MaxTechLabels: 50, RatePerSecond: 100, Burst: 10, MaxRendersPerHost: 5,
	}, miner, nil, 0)
	crawler.Renderer = fake

	budget := 5
	truncated := TruncatedCoverage{}
	page, _, _ := crawler.renderPass(context.Background(), &renderState{
		page: store.Page{
			Hostname: "example.com", URL: pageURL,
			StatusCode: 0, ContentType: "text/plain",
		},
		static: extract.Harvested{},
		budget: &budget, truncated: &truncated,
	})
	if !page.Rendered || page.StatusCode != http.StatusOK || page.ContentType != "text/html" {
		t.Fatalf("rendered metadata wrong: %+v", page)
	}
	foundHeader := false
	for _, header := range page.Headers {
		if header.Name == "x-rendered" && header.Value == "yes" {
			foundHeader = true
		}
	}
	if !foundHeader {
		t.Fatalf("rendered response header missing: %+v", page.Headers)
	}
	if len(page.Cookies) != 1 || page.Cookies[0].Name != "session" {
		t.Fatalf("rendered cookies wrong: %+v", page.Cookies)
	}
	for _, missing := range page.MissingSecurityHeaders {
		if missing == "content-security-policy" {
			t.Fatalf("rendered CSP not classified: %+v", page.MissingSecurityHeaders)
		}
	}
}

// TestRenderPassDeliversCatCounts pins the cat aggregation rule: a
// sighting present in both bodies is delivered once with the higher
// count, a static-only sighting keeps its static count, and a
// rendered-only sighting is delivered once from the render pass.
func TestRenderPassDeliversCatCounts(t *testing.T) {
	shared := "shared-cat-alpha"
	staticOnly := "static-cat-gamma"
	renderedOnly := "rendered-cat-beta"
	staticBody := `<html><body><p>` + shared + `</p><p>` + staticOnly + `</p></body></html>`
	renderedBody := `<html><body><p>` + shared + `</p><p>` + shared + `</p><p>` +
		shared + `</p><p>` + renderedOnly + `</p></body></html>`

	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = io.WriteString(w, staticBody)
	}))
	defer target.Close()

	sets := catTestSets(t, shared, staticOnly, renderedOnly)
	miner := &renderMiner{}
	fake := &stubRenderer{bodies: map[string]render.Result{
		target.URL + "/": {
			URL: target.URL + "/", StatusCode: 200,
			ContentType: "text/html", Body: []byte(renderedBody),
		},
	}}
	client := fetch.New(fetch.Config{Timeout: 5 * time.Second, MaxBodyBytes: 1 << 20})
	crawler := NewCrawler(client, sets, Limits{
		MaxDepth: 1, MaxPagesPerHost: 3, MaxLinksPerPage: 10,
		RatePerSecond: 100, Burst: 10, MaxRendersPerHost: 5,
	}, miner, nil, 0)
	crawler.Renderer = fake

	if err := crawler.Crawl(context.Background(), extract.URLHost(target.URL), target.URL+"/"); err != nil {
		t.Fatalf("Crawl: %v", err)
	}

	counts := map[string]int{}
	rows := map[string]int{}
	for _, row := range miner.cats {
		counts[row.Name] += row.Count
		rows[row.Name]++
	}
	if rows[shared] != 1 || counts[shared] != 3 {
		t.Fatalf("shared cat rows=%d count=%d, want 1 row with the rendered count 3",
			rows[shared], counts[shared])
	}
	if rows[staticOnly] != 1 || counts[staticOnly] != 1 {
		t.Fatalf("static-only cat rows=%d count=%d, want 1 row with count 1",
			rows[staticOnly], counts[staticOnly])
	}
	if rows[renderedOnly] != 1 || counts[renderedOnly] != 1 {
		t.Fatalf("rendered-only cat rows=%d count=%d, want 1 row with count 1",
			rows[renderedOnly], counts[renderedOnly])
	}
}

// TestRenderPassRecordsCrossHostRedirect pins the redirect contract:
// a render result carrying RedirectedTo fires the OnRedirect callback
// once with the crawled host and the destination.
func TestRenderPassRecordsCrossHostRedirect(t *testing.T) {
	staticBody := `<html><head><title>static shell</title></head><body>shell</body></html>`

	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = io.WriteString(w, staticBody)
	}))
	defer target.Close()

	miner := &renderMiner{}
	fake := &stubRenderer{bodies: map[string]render.Result{
		target.URL + "/": {
			URL: target.URL + "/", RedirectedTo: "evil.example.com",
		},
	}}
	var redirects []string
	client := fetch.New(fetch.Config{Timeout: 5 * time.Second, MaxBodyBytes: 1 << 20})
	crawler := NewCrawler(client, &signatures.Sets{}, Limits{
		MaxDepth: 1, MaxPagesPerHost: 3, MaxLinksPerPage: 10,
		RatePerSecond: 100, Burst: 10, MaxRendersPerHost: 5,
	}, miner, nil, 0)
	crawler.Renderer = fake
	crawler.OnRedirect = func(_ context.Context, owner, target string) {
		redirects = append(redirects, owner+"|"+target)
	}

	// Drive the seam directly: the renderer reports a cross-host
	// redirect target and no DOM, the shape the bridge produces after
	// aborting a hostile hop.
	budget := 5
	truncated := TruncatedCoverage{}
	page, _, _ := crawler.renderPass(context.Background(), &renderState{
		page: store.Page{
			Hostname: extract.URLHost(target.URL), URL: target.URL + "/",
			Title: "static shell",
		},
		static: extract.Harvested{Title: "static shell"},
		budget: &budget, truncated: &truncated,
	})
	if page.Rendered {
		t.Fatalf("a redirect-only render must keep the static page: %+v", page)
	}

	if len(redirects) != 1 {
		t.Fatalf("redirects %v, want exactly one", redirects)
	}
	parts := strings.SplitN(redirects[0], "|", 2)
	if parts[0] != extract.URLHost(target.URL) || parts[1] != "evil.example.com" {
		t.Fatalf("redirect payload wrong: %v", redirects)
	}
}

// TestRenderPassMinesRoutesFromRenderedBody pins the page-route
// contract: framework route strings in the rendered DOM land as
// extract.Harvested.Routes on the rendered page delivery, attributed to the
// page URL by the jobs layer.
func TestRenderPassMinesRoutesFromRenderedBody(t *testing.T) {
	staticBody := `<html><head><title>static shell</title></head><body>shell</body></html>`
	renderedBody := `<html><head><title>rendered app</title></head><body>` +
		`<script>var r=[{path:"/shop/:category"}];</script>` +
		`</body></html>`

	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = io.WriteString(w, staticBody)
	}))
	defer target.Close()

	miner := &renderMiner{}
	fake := &stubRenderer{bodies: map[string]render.Result{
		target.URL + "/": {
			URL: target.URL + "/", StatusCode: 200,
			ContentType: "text/html", Body: []byte(renderedBody),
		},
	}}
	client := fetch.New(fetch.Config{Timeout: 5 * time.Second, MaxBodyBytes: 1 << 20})
	crawler := NewCrawler(client, testRouteSets(), Limits{
		MaxDepth: 1, MaxPagesPerHost: 3, MaxLinksPerPage: 10,
		RatePerSecond: 100, Burst: 10, MaxRendersPerHost: 5,
	}, miner, nil, 0)
	crawler.Renderer = fake

	if err := crawler.Crawl(context.Background(), extract.URLHost(target.URL), target.URL+"/"); err != nil {
		t.Fatalf("Crawl: %v", err)
	}

	var renderedRow *store.Page
	var renderedHarvest extract.Harvested
	for i := range miner.pages {
		if miner.pages[i].Rendered {
			renderedRow = &miner.pages[i]
			renderedHarvest = miner.harvests[i]
		}
	}
	if renderedRow == nil {
		t.Fatal("rendered row missing")
	}
	found := false
	for _, route := range renderedHarvest.Routes {
		if route.Route == "/shop/:category" {
			found = true
		}
	}
	if !found {
		t.Fatalf("rendered route not mined: %+v", renderedHarvest.Routes)
	}
}

// loadTestSets loads the shipped base signature tables through the
// shared embedded-table helper for tech-literal-sensitive tests.
func loadTestSets(t *testing.T) *signatures.Sets {
	t.Helper()
	files, err := signatures.BaseFiles()
	if err != nil {
		t.Fatalf("BaseFiles: %v", err)
	}
	base := filepath.Join(t.TempDir(), "base")
	if err := os.MkdirAll(base, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, file := range files {
		if err := os.WriteFile(filepath.Join(base, file.Name), file.Content, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	sets, err := signatures.Load(base, t.TempDir(), io.Discard)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	return sets
}

// catTestSets builds a signature set with the two named cat patterns
// so the delta test controls its own fixtures.
func catTestSets(t *testing.T, names ...string) *signatures.Sets {
	t.Helper()
	dir := t.TempDir()
	var table strings.Builder
	table.WriteString("schema_version = 1\n\n")
	for _, name := range names {
		fmt.Fprintf(&table,
			"[[cat]]\nname = %q\npattern = %q\n\n", name, regexp.QuoteMeta(name))
	}
	if err := os.WriteFile(filepath.Join(dir, "cats.toml"),
		[]byte(table.String()), 0o600); err != nil {
		t.Fatalf("writing cat table: %v", err)
	}
	sets, err := signatures.Load(dir, t.TempDir(), io.Discard)
	if err != nil {
		t.Fatalf("loading cat table: %v", err)
	}
	return sets
}

// TestRenderPassBudgetStopsRenders pins the per-host budget: the
// budget is spent before each render and once exhausted no further
// render happens even for later pages.
func TestRenderPassBudgetStopsRenders(t *testing.T) {
	// Root plus three linked pages, each a distinct body so body-hash
	// dedup never drops a page: the budget, not the dedup, must stop the
	// renders.
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		body := fmt.Sprintf(
			`<html><head><title>page %s</title></head><body>`+
				`<a href="/one">one</a><a href="/two">two</a><a href="/three">three</a></body></html>`,
			r.URL.Path)
		_, _ = io.WriteString(w, body)
	}))
	defer target.Close()

	miner := &renderMiner{}
	fake := &stubRenderer{bodies: map[string]render.Result{}}
	client := fetch.New(fetch.Config{Timeout: 5 * time.Second, MaxBodyBytes: 1 << 20})
	crawler := NewCrawler(client, &signatures.Sets{}, Limits{
		MaxDepth: 1, MaxPagesPerHost: 10, MaxLinksPerPage: 10,
		RatePerSecond: 100, Burst: 10, MaxRendersPerHost: 2,
	}, miner, nil, 0)
	crawler.Renderer = fake
	var stats []CrawlStats
	crawler.OnStats = func(_ context.Context, got CrawlStats) { stats = append(stats, got) }

	host := extract.URLHost(target.URL)
	if err := crawler.Crawl(context.Background(), host, target.URL+"/"); err != nil {
		t.Fatalf("Crawl: %v", err)
	}
	if len(fake.loads) != 2 {
		t.Fatalf("renders %d, want exactly the budget of 2: %v", len(fake.loads), fake.loads)
	}
	if len(stats) != 1 || stats[0].Truncated.Renders != 2 {
		t.Fatalf("skipped renders accounting wrong: %+v", stats)
	}
}

// TestRenderPassRenderedLinksRespectDepthGuard pins the unified
// enqueue path: a rendered-only link past the depth guard is counted
// as depth-blocked coverage loss and never fetched.
func TestRenderPassRenderedLinksRespectDepthGuard(t *testing.T) {
	staticBody := `<html><head><title>shell</title></head><body>shell</body></html>`
	renderedBody := `<html><head><title>app</title></head><body>` +
		`<a href="/hidden">hidden</a></body></html>`

	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = io.WriteString(w, staticBody)
	}))
	defer target.Close()

	miner := &renderMiner{}
	fake := &stubRenderer{bodies: map[string]render.Result{
		target.URL + "/": {
			URL: target.URL + "/", StatusCode: 200,
			ContentType: "text/html", Body: []byte(renderedBody),
		},
	}}
	client := fetch.New(fetch.Config{Timeout: 5 * time.Second, MaxBodyBytes: 1 << 20})
	crawler := NewCrawler(client, &signatures.Sets{}, Limits{
		MaxDepth: 0, MaxPagesPerHost: 3, MaxLinksPerPage: 10,
		RatePerSecond: 100, Burst: 10, MaxRendersPerHost: 5,
	}, miner, nil, 0)
	crawler.Renderer = fake
	var stats []CrawlStats
	crawler.OnStats = func(_ context.Context, got CrawlStats) { stats = append(stats, got) }

	if err := crawler.Crawl(context.Background(), extract.URLHost(target.URL), target.URL+"/"); err != nil {
		t.Fatalf("Crawl: %v", err)
	}
	for _, url := range fake.loads {
		if strings.HasSuffix(url, "/hidden") {
			t.Fatalf("depth-blocked rendered link must not be fetched: %v", fake.loads)
		}
	}
	if len(stats) != 1 || stats[0].Truncated.DepthBlocked != 1 {
		t.Fatalf("depth-blocked accounting wrong: %+v", stats)
	}
}

// TestRenderPassNavigationMissLogsFailure pins the miss-reporting
// contract: a render that returns no usable DOM consumes budget but
// names the miss in the run log with the engine's navigation error.
func TestRenderPassNavigationMissLogsFailure(t *testing.T) {
	staticBody := `<html><head><title>static</title></head><body>hello</body></html>`

	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(staticBody))
	}))
	defer target.Close()

	miner := &renderMiner{}
	fake := &stubRenderer{bodies: map[string]render.Result{
		target.URL + "/": {
			URL:             target.URL + "/",
			NavigationError: "page.goto: net::ERR_ABORTED",
		},
	}}
	client := fetch.New(fetch.Config{Timeout: 5 * time.Second, MaxBodyBytes: 1 << 20})
	crawler := NewCrawler(client, &signatures.Sets{}, Limits{
		MaxDepth: 1, MaxPagesPerHost: 3, MaxLinksPerPage: 10,
		RatePerSecond: 100, Burst: 10, MaxRendersPerHost: 5,
	}, miner, nil, 0)
	crawler.Renderer = fake
	type event struct{ name, detail string }
	var events []event
	crawler.OnRenderEvent = func(_ context.Context, _ string, name, detail string) {
		events = append(events, event{name: name, detail: detail})
	}

	if err := crawler.Crawl(context.Background(), extract.URLHost(target.URL), target.URL+"/"); err != nil {
		t.Fatalf("Crawl: %v", err)
	}
	if len(events) != 1 || events[0].name != "render failed" ||
		!strings.Contains(events[0].detail, "net::ERR_ABORTED") {
		t.Fatalf("render events %+v, want one render failed with the navigation error", events)
	}
	requireStaticPage(t, miner.pages, target.URL+"/", "static")
}

// TestRenderPassTruncatedRenderSkipsWithEvent pins the truncated
// render contract: an over-cap navigation body is discarded, no
// rendered row is delivered, and the diagnostic reaches the run log.
func TestRenderPassTruncatedRenderSkipsWithEvent(t *testing.T) {
	staticBody := `<html><head><title>static</title></head><body>hello</body></html>`

	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(staticBody))
	}))
	defer target.Close()

	miner := &renderMiner{}
	fake := &stubRenderer{bodies: map[string]render.Result{
		target.URL + "/": {
			URL:         target.URL + "/",
			StatusCode:  200,
			ContentType: "text/html",
			Body:        []byte(`<html><body>partial</body></html>`),
			Truncated:   true,
		},
	}}
	client := fetch.New(fetch.Config{Timeout: 5 * time.Second, MaxBodyBytes: 1 << 20})
	crawler := NewCrawler(client, &signatures.Sets{}, Limits{
		MaxDepth: 1, MaxPagesPerHost: 3, MaxLinksPerPage: 10,
		RatePerSecond: 100, Burst: 10, MaxRendersPerHost: 5,
	}, miner, nil, 0)
	crawler.Renderer = fake
	var events []string
	crawler.OnRenderEvent = func(_ context.Context, _ string, event, _ string) {
		events = append(events, event)
	}
	var stats []CrawlStats
	crawler.OnStats = func(_ context.Context, got CrawlStats) { stats = append(stats, got) }
	var truncatedEvents []TruncatedCoverage
	crawler.OnTruncated = func(_ context.Context, _ string, truncated TruncatedCoverage) {
		truncatedEvents = append(truncatedEvents, truncated)
	}

	if err := crawler.Crawl(context.Background(), extract.URLHost(target.URL), target.URL+"/"); err != nil {
		t.Fatalf("Crawl: %v", err)
	}
	if len(events) != 1 || events[0] != "render truncated" {
		t.Fatalf("render events %v, want one render truncated", events)
	}
	if len(stats) != 1 || stats[0].Truncated.RenderTruncated != 1 {
		t.Fatalf("truncated render count missing from stats: %+v", stats)
	}
	if len(truncatedEvents) != 1 || truncatedEvents[0].RenderTruncated != 1 {
		t.Fatalf("truncated render coverage = %+v, want one body-cap event", truncatedEvents)
	}
	requireStaticPage(t, miner.pages, target.URL+"/", "static")
}

// TestRenderPassDiscardsWallConsistentRender pins the wall-marker
// rule: a render whose navigation response matches a shipped wall
// marker is discarded, the static row survives, no rendered row is
// delivered, and the run log carries the wall event.
func TestRenderPassDiscardsWallConsistentRender(t *testing.T) {
	staticBody := `<html><head><title>static</title></head><body>hello</body></html>`

	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(staticBody))
	}))
	defer target.Close()

	// The shipped cloudflare marker keys on the cf-mitigated header
	// and body regexes with no status code, so this test compiles its
	// own status marker to exercise the status-code path.
	sets := &signatures.Sets{}
	marker := compileTestMarker(t, "[[wall_marker]]\nname = \"test-wall\"\nstatus_codes = [503]")
	sets.WallMarkers = []signatures.WallMarker{*marker}

	miner := &renderMiner{}
	fake := &stubRenderer{bodies: map[string]render.Result{
		target.URL + "/": {
			URL:            target.URL + "/",
			StatusCode:     503,
			ContentType:    "text/html",
			Body:           []byte(`<html><title>checking</title></html>`),
			NavigationBody: []byte(`<html><title>checking</title></html>`),
		},
	}}
	client := fetch.New(fetch.Config{Timeout: 5 * time.Second, MaxBodyBytes: 1 << 20})
	crawler := NewCrawler(client, sets, Limits{
		MaxDepth: 1, MaxPagesPerHost: 3, MaxLinksPerPage: 10,
		RatePerSecond: 100, Burst: 10, MaxRendersPerHost: 5,
	}, miner, nil, 0)
	crawler.Renderer = fake
	type event struct{ name, detail string }
	var events []event
	crawler.OnRenderEvent = func(_ context.Context, _ string, name, detail string) {
		events = append(events, event{name: name, detail: detail})
	}

	host := extract.URLHost(target.URL)
	if err := crawler.Crawl(context.Background(), host, target.URL+"/"); err != nil {
		t.Fatalf("Crawl: %v", err)
	}
	requireStaticPage(t, miner.pages, target.URL+"/", "static")
	if len(events) != 1 || events[0].name != "render hit wall marker" ||
		events[0].detail != target.URL+"/" {
		t.Fatalf("render events %+v, want one render hit wall marker for the page", events)
	}
}

// TestRenderPassWallCheckUsesNavigationBody pins the wall-marker byte
// contract: the check inspects the raw navigation body, not the
// serialized DOM that JavaScript may have rewritten.
func TestRenderPassWallCheckUsesNavigationBody(t *testing.T) {
	const pageURL = "https://example.com/"
	fake := &stubRenderer{bodies: map[string]render.Result{
		pageURL: {
			URL:            pageURL,
			StatusCode:     http.StatusOK,
			ContentType:    "text/html",
			Body:           []byte(`<html><body>clean rendered dom</body></html>`),
			NavigationBody: []byte(`<html><body>Just a Moment...</body></html>`),
		},
	}}
	client := fetch.New(fetch.Config{Timeout: 5 * time.Second, MaxBodyBytes: 1 << 20})
	miner := &renderMiner{}
	crawler := NewCrawler(client, loadTestSets(t), Limits{
		MaxDepth: 1, MaxPagesPerHost: 3, MaxLinksPerPage: 10,
		MaxTechLabels: 50, RatePerSecond: 100, Burst: 10, MaxRendersPerHost: 5,
	}, miner, nil, 0)
	crawler.Renderer = fake
	var events []string
	crawler.OnRenderEvent = func(_ context.Context, _ string, event, _ string) {
		events = append(events, event)
	}

	budget := 5
	truncated := TruncatedCoverage{}
	page, _, _ := crawler.renderPass(context.Background(), &renderState{
		page: store.Page{
			Hostname: "example.com", URL: pageURL, Title: "static",
		},
		static: extract.Harvested{Title: "static"},
		budget: &budget, truncated: &truncated,
	})
	if page.Rendered {
		t.Fatalf("navigation-body wall marker accepted as rendered: %+v", page)
	}
	if len(events) != 1 || events[0] != "render hit wall marker" {
		t.Fatalf("render events %v, want one wall marker hit", events)
	}
}

// TestRenderPassSurvivesRendererError pins the fail-soft contract: a
// renderer error keeps the static row and never aborts the crawl.
func TestRenderPassSurvivesRendererError(t *testing.T) {
	staticBody := `<html><head><title>static</title></head><body>hello</body></html>`

	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(staticBody))
	}))
	defer target.Close()

	miner := &renderMiner{}
	fake := &stubRenderer{loadErr: errors.New("browser gone")}
	client := fetch.New(fetch.Config{Timeout: 5 * time.Second, MaxBodyBytes: 1 << 20})
	crawler := NewCrawler(client, &signatures.Sets{}, Limits{
		MaxDepth: 1, MaxPagesPerHost: 3, MaxLinksPerPage: 10,
		RatePerSecond: 100, Burst: 10, MaxRendersPerHost: 5,
	}, miner, nil, 0)
	crawler.Renderer = fake

	host := extract.URLHost(target.URL)
	if err := crawler.Crawl(context.Background(), host, target.URL+"/"); err != nil {
		t.Fatalf("Crawl must survive a render error: %v", err)
	}
	requireStaticPage(t, miner.pages, target.URL+"/", "static")
}

// TestRenderPassSkippedWhenDisabled pins the lane-off contract: a nil
// renderer and a zero budget both produce no render calls, no rendered
// rows, and a normal static crawl.
func TestRenderPassSkippedWhenDisabled(t *testing.T) {
	tests := []struct {
		name         string
		withRenderer bool
		renderBudget int
	}{
		{name: "nil renderer", withRenderer: false, renderBudget: 5},
		{name: "zero budget", withRenderer: true, renderBudget: 0},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			staticBody := `<html><head><title>static</title></head><body>hello</body></html>`
			target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "text/html")
				_, _ = w.Write([]byte(staticBody))
			}))
			defer target.Close()

			miner := &renderMiner{}
			fake := &stubRenderer{}
			client := fetch.New(fetch.Config{Timeout: 5 * time.Second, MaxBodyBytes: 1 << 20})
			crawler := NewCrawler(client, &signatures.Sets{}, Limits{
				MaxDepth: 1, MaxPagesPerHost: 3, MaxLinksPerPage: 10,
				RatePerSecond: 100, Burst: 10, MaxRendersPerHost: test.renderBudget,
			}, miner, nil, 0)
			if test.withRenderer {
				crawler.Renderer = fake
			}
			if err := crawler.Crawl(context.Background(), extract.URLHost(target.URL), target.URL+"/"); err != nil {
				t.Fatalf("Crawl: %v", err)
			}
			if len(fake.loads) != 0 {
				t.Fatalf("disabled lane must not render, got %v", fake.loads)
			}
			if len(miner.pages) == 0 {
				t.Fatal("static crawl must still deliver its page row")
			}
			for _, page := range miner.pages {
				if page.Rendered {
					t.Fatalf("disabled lane must not deliver rendered rows: %+v", page)
				}
			}
		})
	}
}

// TestRenderPassNonOKRenderKeepsStaticRow pins the 200-only rule on
// the render lane: a non-200 rendered navigation that is not a wall
// marker is a miss, the static row survives, and the run log names the
// status.
func TestRenderPassNonOKRenderKeepsStaticRow(t *testing.T) {
	const pageURL = "https://example.com/"
	miner := &renderMiner{}
	fake := &stubRenderer{bodies: map[string]render.Result{
		pageURL: {
			URL: pageURL, StatusCode: http.StatusForbidden,
			ContentType: "text/html", Body: []byte(`<html>blocked</html>`),
		},
	}}
	client := fetch.New(fetch.Config{Timeout: 5 * time.Second, MaxBodyBytes: 1 << 20})
	crawler := NewCrawler(client, &signatures.Sets{}, Limits{
		MaxDepth: 1, MaxPagesPerHost: 3, MaxLinksPerPage: 10, MaxTechLabels: 50,
		RatePerSecond: 100, Burst: 10, MaxRendersPerHost: 5,
	}, miner, nil, 0)
	crawler.Renderer = fake
	type event struct{ name, detail string }
	var events []event
	crawler.OnRenderEvent = func(_ context.Context, _ string, name, detail string) {
		events = append(events, event{name: name, detail: detail})
	}

	budget := 5
	truncated := TruncatedCoverage{}
	page, _, _ := crawler.renderPass(context.Background(), &renderState{
		page: store.Page{
			Hostname: "example.com", URL: pageURL, Title: "static title",
		},
		static: extract.Harvested{Title: "static title"},
		budget: &budget, truncated: &truncated,
	})
	if page.Rendered || page.Title != "static title" {
		t.Fatalf("non-200 render replaced the static page: %+v", page)
	}
	if len(miner.pages) != 0 {
		t.Fatalf("renderPass must deliver no page row itself: %+v", miner.pages)
	}
	if len(events) != 1 || events[0].name != "render failed" ||
		!strings.Contains(events[0].detail, "status 403") {
		t.Fatalf("render events %+v, want one render failed naming status 403", events)
	}
}

// TestRenderPassNonHTMLRenderKeepsStaticRow pins the HTML-only rule:
// a 200 rendered navigation with a non-HTML content type is a miss,
// the static row survives, and the run log names the content type.
func TestRenderPassNonHTMLRenderKeepsStaticRow(t *testing.T) {
	const pageURL = "https://example.com/"
	miner := &renderMiner{}
	fake := &stubRenderer{bodies: map[string]render.Result{
		pageURL: {
			URL: pageURL, StatusCode: http.StatusOK,
			ContentType: "application/json", Body: []byte(`{"ok":true}`),
		},
	}}
	client := fetch.New(fetch.Config{Timeout: 5 * time.Second, MaxBodyBytes: 1 << 20})
	crawler := NewCrawler(client, &signatures.Sets{}, Limits{
		MaxDepth: 1, MaxPagesPerHost: 3, MaxLinksPerPage: 10, MaxTechLabels: 50,
		RatePerSecond: 100, Burst: 10, MaxRendersPerHost: 5,
	}, miner, nil, 0)
	crawler.Renderer = fake
	type event struct{ name, detail string }
	var events []event
	crawler.OnRenderEvent = func(_ context.Context, _ string, name, detail string) {
		events = append(events, event{name: name, detail: detail})
	}

	budget := 5
	truncated := TruncatedCoverage{}
	page, _, _ := crawler.renderPass(context.Background(), &renderState{
		page: store.Page{
			Hostname: "example.com", URL: pageURL, Title: "static title",
		},
		static: extract.Harvested{Title: "static title"},
		budget: &budget, truncated: &truncated,
	})
	if page.Rendered || page.Title != "static title" {
		t.Fatalf("non-HTML render replaced the static page: %+v", page)
	}
	if len(events) != 1 || events[0].name != "render failed" ||
		!strings.Contains(events[0].detail, "application/json") {
		t.Fatalf("render events %+v, want one render failed naming the content type", events)
	}
}

// TestRenderPassResolvesLinksAgainstFinalURL pins the redirect base
// rule: a same-host redirect lands the rendered document on a final
// URL, and relative links resolve against that terminal URL.
func TestRenderPassResolvesLinksAgainstFinalURL(t *testing.T) {
	const pageURL = "https://example.com/start"
	const finalURL = "https://example.com/en/home"
	renderedBody := `<html><body><a href="about">about</a></body></html>`

	miner := &renderMiner{}
	fake := &stubRenderer{bodies: map[string]render.Result{
		pageURL: {
			URL: pageURL, FinalURL: finalURL, StatusCode: http.StatusOK,
			ContentType: "text/html", Body: []byte(renderedBody),
		},
	}}
	client := fetch.New(fetch.Config{Timeout: 5 * time.Second, MaxBodyBytes: 1 << 20})
	crawler := NewCrawler(client, &signatures.Sets{}, Limits{
		MaxDepth: 1, MaxPagesPerHost: 3, MaxLinksPerPage: 10, MaxTechLabels: 50,
		RatePerSecond: 100, Burst: 10, MaxRendersPerHost: 5,
	}, miner, nil, 0)
	crawler.Renderer = fake

	budget := 5
	truncated := TruncatedCoverage{}
	page, harvested, _ := crawler.renderPass(context.Background(), &renderState{
		page: store.Page{
			Hostname: "example.com", URL: pageURL, Title: "static",
		},
		static: extract.Harvested{Title: "static"},
		budget: &budget, truncated: &truncated,
	})
	if !page.Rendered {
		t.Fatalf("render must replace the static page: %+v", page)
	}
	want := "https://example.com/en/about"
	found := false
	for _, link := range harvested.Links {
		if link == want {
			found = true
		}
	}
	if !found {
		t.Fatalf("relative link not resolved against the final URL: %v", harvested.Links)
	}
}

// TestMergeFormsAndLinksDedupe pins the rendered delivery union: a
// form or URL present in both harvests appears once, static first.
func TestMergeFormsAndLinksDedupe(t *testing.T) {
	staticForms := []extract.Form{
		{Action: "/static", Method: "post"},
		{Action: "/shared", Method: "get"},
	}
	renderedForms := []extract.Form{
		{Action: "/shared", Method: "get"},
		{Action: "/rendered", Method: "get"},
	}
	mergedForms := mergeForms(staticForms, renderedForms, 10)
	if len(mergedForms) != 3 || mergedForms[0].Action != "/static" ||
		mergedForms[2].Action != "/rendered" {
		t.Fatalf("merged forms wrong: %+v", mergedForms)
	}
	mergedLinks := mergeURLs(
		[]string{"https://example.com/a", "https://example.com/shared"},
		[]string{"https://example.com/shared", "https://example.com/b"},
		10,
	)
	if len(mergedLinks) != 3 || mergedLinks[0] != "https://example.com/a" ||
		mergedLinks[2] != "https://example.com/b" {
		t.Fatalf("merged links wrong: %v", mergedLinks)
	}
}

// TestRenderPassMergedHarvestsRespectPageCaps pins the cap contract:
// merging static and rendered harvests truncates links and forms at the
// configured per-page limits instead of doubling them.
func TestRenderPassMergedHarvestsRespectPageCaps(t *testing.T) {
	staticBody := `<html><head><title>static</title></head><body>` +
		`<a href="/static-1">s1</a><a href="/static-2">s2</a>` +
		`<form action="/static-form-1" method="post"><input name="a"></form>` +
		`<form action="/static-form-2" method="post"><input name="b"></form>` +
		`</body></html>`
	renderedBody := `<html><head><title>rendered</title></head><body>` +
		`<a href="/rendered-1">r1</a><a href="/rendered-2">r2</a>` +
		`<form action="/rendered-form-1" method="post"><input name="c"></form>` +
		`<form action="/rendered-form-2" method="post"><input name="d"></form>` +
		`</body></html>`
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = io.WriteString(w, staticBody)
	}))
	defer target.Close()

	miner := &renderMiner{}
	fake := &stubRenderer{bodies: map[string]render.Result{
		target.URL + "/": {
			URL: target.URL + "/", StatusCode: 200,
			ContentType: "text/html", Body: []byte(renderedBody),
		},
	}}
	client := fetch.New(fetch.Config{Timeout: 5 * time.Second, MaxBodyBytes: 1 << 20})
	crawler := NewCrawler(client, &signatures.Sets{}, Limits{
		MaxDepth: 1, MaxPagesPerHost: 1, MaxLinksPerPage: 2,
		MaxFormsPerPage: 2, RatePerSecond: 100, Burst: 10, MaxRendersPerHost: 5,
	}, miner, nil, 0)
	crawler.Renderer = fake

	if err := crawler.Crawl(context.Background(), extract.URLHost(target.URL), target.URL+"/"); err != nil {
		t.Fatalf("Crawl: %v", err)
	}
	if len(miner.harvests) != 1 {
		t.Fatalf("harvests = %d, want 1", len(miner.harvests))
	}
	harvested := miner.harvests[0]
	if len(harvested.Links) != 2 || harvested.Links[0] != target.URL+"/static-1" ||
		harvested.Links[1] != target.URL+"/static-2" {
		t.Fatalf("merged links over page cap: %v", harvested.Links)
	}
	if len(harvested.Forms) != 2 || harvested.Forms[0].Action != target.URL+"/static-form-1" ||
		harvested.Forms[1].Action != target.URL+"/static-form-2" {
		t.Fatalf("merged forms over page cap: %+v", harvested.Forms)
	}
}

// TestRenderPassDuplicateShellsPastBudgetCounted pins the skipped
// render accounting: duplicate SPA shells dropped by body-hash dedup
// after the per-host render budget is spent still count as skipped
// renders instead of vanishing silently.
func TestRenderPassDuplicateShellsPastBudgetCounted(t *testing.T) {
	staticBody := `<html><head><title>spa shell</title></head><body>` +
		`<a href="/dashboard">dashboard</a></body></html>`
	renderedBody := `<html><head><title>home</title></head><body>home</body></html>`
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = io.WriteString(w, staticBody)
	}))
	defer target.Close()

	miner := &renderMiner{}
	fake := &stubRenderer{bodies: map[string]render.Result{
		target.URL + "/": {
			URL: target.URL + "/", StatusCode: 200,
			ContentType: "text/html", Body: []byte(renderedBody),
		},
	}}
	client := fetch.New(fetch.Config{Timeout: 5 * time.Second, MaxBodyBytes: 1 << 20})
	crawler := NewCrawler(client, &signatures.Sets{}, Limits{
		MaxDepth: 1, MaxPagesPerHost: 5, MaxLinksPerPage: 10,
		RatePerSecond: 100, Burst: 10, MaxRendersPerHost: 1,
	}, miner, nil, 0)
	crawler.Renderer = fake
	var stats []CrawlStats
	crawler.OnStats = func(_ context.Context, got CrawlStats) { stats = append(stats, got) }

	if err := crawler.Crawl(context.Background(), extract.URLHost(target.URL), target.URL+"/"); err != nil {
		t.Fatalf("Crawl: %v", err)
	}
	if len(stats) != 1 || stats[0].Truncated.Renders != 1 {
		t.Fatalf("duplicate shell past budget not counted: %+v", stats)
	}
	if len(miner.pages) != 1 || miner.pages[0].URL != target.URL+"/" || !miner.pages[0].Rendered {
		t.Fatalf("duplicate shell delivery rows = %+v, want only the rendered root", miner.pages)
	}
}

// TestRenderPassRequestBudgetExhaustedWarns pins the render request
// cap warning: an engine that reports request-cap exhaustion must
// surface a render event and count the truncated render coverage.
func TestRenderPassRequestBudgetExhaustedWarns(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = io.WriteString(w, `<html><body>static</body></html>`)
	}))
	defer target.Close()

	miner := &renderMiner{}
	fake := &stubRenderer{bodies: map[string]render.Result{
		target.URL + "/": {
			URL: target.URL + "/", StatusCode: 200,
			ContentType: "text/html", Body: []byte(`<html><body>rendered</body></html>`),
			Requests: 50, RequestBudgetExhausted: true,
		},
	}}
	client := fetch.New(fetch.Config{Timeout: 5 * time.Second, MaxBodyBytes: 1 << 20})
	crawler := NewCrawler(client, &signatures.Sets{}, Limits{
		MaxDepth: 1, MaxPagesPerHost: 3, MaxLinksPerPage: 10,
		RatePerSecond: 100, Burst: 10, MaxRendersPerHost: 5,
	}, miner, nil, 0)
	crawler.Renderer = fake
	type event struct{ name, detail string }
	var events []event
	crawler.OnRenderEvent = func(_ context.Context, _ string, name, detail string) {
		events = append(events, event{name: name, detail: detail})
	}
	var stats []CrawlStats
	crawler.OnStats = func(_ context.Context, got CrawlStats) { stats = append(stats, got) }

	if err := crawler.Crawl(context.Background(), extract.URLHost(target.URL), target.URL+"/"); err != nil {
		t.Fatalf("Crawl: %v", err)
	}
	if len(events) != 1 || events[0].name != "render request budget exhausted" ||
		!strings.Contains(events[0].detail, "50 requests serviced") {
		t.Fatalf("request budget events = %+v", events)
	}
	if len(stats) != 1 || stats[0].Truncated.RenderRequests != 1 {
		t.Fatalf("request budget truncation not counted: %+v", stats)
	}
}

// requireStaticPage asserts the crawl delivered exactly one static page
// row for url: a regressed fail-soft path that drops the row or returns
// a zero page turns this red.
func requireStaticPage(t *testing.T, pages []store.Page, url, title string) store.Page {
	t.Helper()
	if len(pages) != 1 {
		t.Fatalf("page rows = %+v, want exactly one static row", pages)
	}
	page := pages[0]
	if page.URL != url || page.Rendered || page.StatusCode != http.StatusOK ||
		page.Title != title {
		t.Fatalf("static row lost or altered: %+v", page)
	}
	return page
}

// compileTestMarker writes the wall-marker TOML through the signatures
// loader (base tier) so the test exercises the real validation path.
func compileTestMarker(t *testing.T, content string) *signatures.WallMarker {
	t.Helper()
	base := t.TempDir()
	if err := os.WriteFile(filepath.Join(base, "wall-markers.toml"), []byte(content), 0o600); err != nil {
		t.Fatalf("writing marker table: %v", err)
	}
	sets, err := signatures.Load(base, t.TempDir(), io.Discard)
	if err != nil {
		t.Fatalf("loading marker table: %v", err)
	}
	if len(sets.WallMarkers) != 1 {
		t.Fatalf("markers %d, want 1", len(sets.WallMarkers))
	}
	return &sets.WallMarkers[0]
}
