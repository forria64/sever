package jobs

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/forria64/sever/internal/config"
	"github.com/forria64/sever/internal/extract"
	"github.com/forria64/sever/internal/fetch"
	"github.com/forria64/sever/internal/gate"
	"github.com/forria64/sever/internal/render"
	"github.com/forria64/sever/internal/scope"
	"github.com/forria64/sever/internal/signatures"
	"github.com/forria64/sever/internal/store"
)

// surfaceTestRunner builds a StageRunner and store wired to a fixture
// server through the fetch transport, so stageSurface crawls a real
// HTML page without touching the network.
func surfaceTestRunner(
	t *testing.T, server *httptest.Server,
) (*store.DB, *StageRunner, int64) {
	t.Helper()
	cfg, err := config.LoadDefault()
	if err != nil {
		t.Fatalf("LoadDefault: %v", err)
	}
	cfg.Nmap.Enabled = false
	cfg.Surface.CrawlRetryPass = false
	st, err := store.New(filepath.Join(t.TempDir(), "targets"))
	if err != nil {
		t.Fatalf("store.New: %v", err)
	}
	configureTestLogLimits(t, st)
	db, err := st.Open(context.Background(), "example.com")
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	client := fetch.New(fetch.Config{
		UserAgent: "sever-test", Timeout: 5 * time.Second, MaxBodyBytes: 65536,
	})
	client.HTTP.Transport = &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
		},
	}
	runner := &StageRunner{Deps: StageDeps{
		Config: cfg, Sigs: &signatures.Sets{}, Fetch: client,
	}}
	runID, err := db.StartRun(context.Background(), time.Now())
	if err != nil {
		t.Fatalf("StartRun: %v", err)
	}
	return db, runner, runID
}

// TestStageSurfaceWithoutRenderEngineCrawls pins the typed-nil guard:
// a nil render factory (disabled lane) and a factory error (missing
// driver) must both leave the crawler's Renderer truly nil, crawl the
// HTML page, and persist its page row. A typed nil *render.Engine in
// the interface would panic on the first render call.
func TestStageSurfaceWithoutRenderEngineCrawls(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html><body>static root</body></html>`))
	}))
	t.Cleanup(server.Close)

	tests := []struct {
		name         string
		factory      RenderFactory
		wantSkipNote bool
	}{
		{name: "nil factory", factory: nil},
		{
			name: "factory error",
			factory: func() (RenderEngine, error) {
				return nil, errors.New("driver missing")
			},
			wantSkipNote: true,
		},
		{
			name: "nil engine",
			factory: func() (RenderEngine, error) {
				return nil, nil
			},
		},
		{
			name: "typed nil engine",
			factory: func() (RenderEngine, error) {
				var engine *render.Engine
				return engine, nil
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			db, runner, runID := surfaceTestRunner(t, server)
			runner.Deps.Render = test.factory
			ctx := context.Background()
			host := "www.example.com"
			if err := db.UpsertSubdomain(ctx, host, []string{"192.0.2.10"}, time.Now(), runID); err != nil {
				t.Fatalf("UpsertSubdomain: %v", err)
			}
			matcher, err := scope.Parse(nil, nil, "example.com")
			if err != nil {
				t.Fatalf("scope.Parse: %v", err)
			}
			decisions := []gate.Decision{{
				Hostname: host, Class: gate.ClassCustomer, Action: gate.ActionFull,
			}}
			progress := Progress{Store: db, RunID: runID}
			if _, err := runner.stageSurface(
				ctx, db, "example.com", runID, progress, decisions, matcher,
			); err != nil {
				t.Fatalf("stageSurface: %v", err)
			}
			pages, err := db.ListPages(ctx, host, 10)
			if err != nil || len(pages) != 1 {
				t.Fatalf("page rows = %+v, err %v; want one crawled page", pages, err)
			}
			page := pages[0]
			if page.Error != "" || page.StatusCode != http.StatusOK ||
				page.URL != "https://"+host+"/" || page.BodyHash == "" {
				t.Fatalf("page row = %+v; want a successful HTML crawl", page)
			}
			events, _, err := db.ListLogEvents(ctx, store.LogFilter{ServerRunID: &runID, Limit: 100})
			if err != nil {
				t.Fatalf("ListLogEvents: %v", err)
			}
			skipNotes := 0
			for _, event := range events {
				if strings.HasSuffix(event.Event, "headless render skipped") {
					skipNotes++
				}
			}
			want := 0
			if test.wantSkipNote {
				want = 1
			}
			if skipNotes != want {
				t.Fatalf("headless render skipped events = %d, want %d", skipNotes, want)
			}
		})
	}
}

// TestStageSurfaceSkipsRenderFactoryWithoutCrawlHosts pins the launch
// guard: an empty crawl list never invokes the render factory.
func TestStageSurfaceSkipsRenderFactoryWithoutCrawlHosts(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html><body>unused</body></html>`))
	}))
	t.Cleanup(server.Close)

	db, runner, runID := surfaceTestRunner(t, server)
	called := false
	runner.Deps.Render = func() (RenderEngine, error) {
		called = true
		return nil, errors.New("driver missing")
	}
	matcher, err := scope.Parse(nil, nil, "example.com")
	if err != nil {
		t.Fatalf("scope.Parse: %v", err)
	}
	progress := Progress{Store: db, RunID: runID}
	if _, err := runner.stageSurface(
		context.Background(), db, "example.com", runID, progress, nil, matcher,
	); err != nil {
		t.Fatalf("stageSurface: %v", err)
	}
	if called {
		t.Fatal("render factory invoked with no crawlable hosts")
	}
}

// TestStageSurfaceLogsCrawlCoverageTruncated pins the coverage warn
// wiring: a crawl whose page budget leaves queued links emits one
// warn-level crawl coverage truncated event carrying the counts.
func TestStageSurfaceLogsCrawlCoverageTruncated(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html><body><a href="/p1">1</a><a href="/p2">2</a></body></html>`))
	}))
	t.Cleanup(server.Close)

	db, runner, runID := surfaceTestRunner(t, server)
	runner.Deps.Config.Surface.MaxPagesPerHost = 1
	ctx := context.Background()
	host := "www.example.com"
	if err := db.UpsertSubdomain(ctx, host, []string{"192.0.2.10"}, time.Now(), runID); err != nil {
		t.Fatalf("UpsertSubdomain: %v", err)
	}
	matcher, err := scope.Parse(nil, nil, "example.com")
	if err != nil {
		t.Fatalf("scope.Parse: %v", err)
	}
	decisions := []gate.Decision{{
		Hostname: host, Class: gate.ClassCustomer, Action: gate.ActionFull,
	}}
	progress := Progress{Store: db, RunID: runID}
	if _, err := runner.stageSurface(
		ctx, db, "example.com", runID, progress, decisions, matcher,
	); err != nil {
		t.Fatalf("stageSurface: %v", err)
	}
	events, _, err := db.ListLogEvents(ctx, store.LogFilter{ServerRunID: &runID, Limit: 100})
	if err != nil {
		t.Fatalf("ListLogEvents: %v", err)
	}
	found := 0
	for _, event := range events {
		if !strings.HasSuffix(event.Event, "crawl coverage truncated") {
			continue
		}
		found++
		if !strings.Contains(event.Event, "[warn]") || event.Host != host {
			t.Fatalf("truncation event wrong: %+v", event)
		}
		const wantDetail = "2 links queued over page budget, 0 links past depth, " +
			"0 bundles unmined, 0 chunks unmined, 0 maps skipped, " +
			"0 renders skipped, 0 render requests over budget, " +
			"0 renders over body cap, 0 doc paths unprobed, " +
			"0 links/0 forms/0 routes/0 headers/0 cookies/0 params/0 shapes/0 sitemaps dropped, " +
			"0 custom fields/0 asset versions/0 source map secrets capped"
		if event.Detail != wantDetail {
			t.Fatalf("truncation detail = %q, want %q", event.Detail, wantDetail)
		}
	}
	if found != 1 {
		t.Fatalf("crawl coverage truncated events = %d, want 1 in %+v", found, events)
	}
}

// TestRecordingMinerPageRoutesAttributedToPageURL pins the page-body
// route write: routes mined from a rendered DOM land in the routes
// table attributed to the page URL, where bundle-mined routes sit on
// the bundle URL, and their path parameters land in params.
func TestRecordingMinerPageRoutesAttributedToPageURL(t *testing.T) {
	db, miner, ctx := newBlobRecordingMiner(t, nil, 0)
	miner.Page(ctx, store.Page{
		Hostname: "example.com", URL: "https://example.com/", StatusCode: 200,
	}, extract.Harvested{Routes: []extract.RouteHit{{
		Route: "/shop/:id", Params: ":id", Framework: "nextjs",
	}}})
	rows, err := db.ListRoutes(ctx, 10)
	if err != nil || len(rows) != 1 {
		t.Fatalf("routes = %+v, err %v; want one row", rows, err)
	}
	row := rows[0]
	if row.Route != "/shop/:id" || row.BundleURL != "https://example.com/" ||
		row.Framework != "nextjs" {
		t.Fatalf("route row wrong: %+v", row)
	}
	params, err := db.ListParams(ctx, "id", 10)
	if err != nil || len(params) != 1 {
		t.Fatalf("params = %+v, err %v; want the route path parameter", params, err)
	}
	if params[0].Name != "id" || params[0].Location != extract.ParamLocationPath ||
		params[0].SourceURL != "https://example.com/" {
		t.Fatalf("route param row wrong: %+v", params[0])
	}
}

// fakeRenderEngine is the jobs-side seam double for the render engine:
// it records renders, throttle requests, and Close so the enabled
// stageSurface wiring can be tested without a real browser.
type fakeRenderEngine struct {
	mu            sync.Mutex
	rendered      []string
	throttle      *render.Throttle
	throttleCalls int
	closed        bool
	result        render.Result
}

func (f *fakeRenderEngine) Render(_ context.Context, url string) (render.Result, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rendered = append(f.rendered, url)
	result := f.result
	result.URL = url
	return result, nil
}

func (f *fakeRenderEngine) Throttle() *render.Throttle {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.throttleCalls++
	return f.throttle
}

func (f *fakeRenderEngine) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed = true
	return nil
}

// throttleProbeEngine routes every render through the shared throttle
// so the stage wiring test can prove static and render traffic draw
// from the same bucket.
type throttleProbeEngine struct {
	throttle *render.Throttle
	waitErr  chan error
}

func (e *throttleProbeEngine) Render(ctx context.Context, url string) (render.Result, error) {
	err := e.throttle.Wait(ctx, render.HostKey(url))
	e.waitErr <- err
	return render.Result{
		URL: url, StatusCode: http.StatusOK, ContentType: "text/html",
		Body: []byte(`<html><body>probe</body></html>`),
	}, err
}

func (e *throttleProbeEngine) Throttle() *render.Throttle { return e.throttle }

func (e *throttleProbeEngine) Close() error { return nil }

// TestStageSurfaceSharesRenderThrottle pins the shared-bucket contract:
// the robots fetch and the static page fetch consume the two burst
// tokens, so a render that draws from the same throttle must wait until
// the test deadline instead of getting a third token from a fresh bucket.
func TestStageSurfaceSharesRenderThrottle(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html><body>static</body></html>`))
	}))
	t.Cleanup(server.Close)
	db, runner, runID := surfaceTestRunner(t, server)
	shared := render.NewThrottle(0.001, 2, 0)
	engine := &throttleProbeEngine{throttle: shared, waitErr: make(chan error, 1)}
	runner.Deps.Render = func() (RenderEngine, error) { return engine, nil }
	host := "www.example.com"
	if err := db.UpsertSubdomain(context.Background(), host, []string{"192.0.2.10"}, time.Now(), runID); err != nil {
		t.Fatalf("UpsertSubdomain: %v", err)
	}
	matcher, err := scope.Parse(nil, nil, "example.com")
	if err != nil {
		t.Fatalf("scope.Parse: %v", err)
	}
	decisions := []gate.Decision{{
		Hostname: host, Class: gate.ClassCustomer, Action: gate.ActionFull,
	}}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	progress := Progress{Store: db, RunID: runID}
	_, _ = runner.stageSurface(ctx, db, "example.com", runID, progress, decisions, matcher)
	select {
	case waitErr := <-engine.waitErr:
		if !errors.Is(waitErr, context.DeadlineExceeded) {
			t.Fatalf("render throttle wait = %v, want deadline exceeded from shared bucket", waitErr)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("render lane did not wait on the shared throttle")
	}
}

// TestStageSurfaceEnabledRenderEngineWiring pins the enabled lane
// wiring: the stage assigns the renderer and shared throttle, logs the
// enabled lane, routes render events, redirects, and truncation into
// the run log and store, and closes the engine.
func TestStageSurfaceEnabledRenderEngineWiring(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html><head><title>static</title></head><body>static</body></html>`))
	}))
	t.Cleanup(server.Close)
	db, runner, runID := surfaceTestRunner(t, server)
	engine := &fakeRenderEngine{
		throttle: render.NewThrottle(100, 10, 0),
		result: render.Result{
			StatusCode:  200,
			ContentType: "text/html",
			Body:        []byte(`<html><head><title>rendered</title></head><body>rendered</body></html>`),
			Requests:    50, RequestBudgetExhausted: true,
			RedirectedTo: "other.example.org:443",
		},
	}
	runner.Deps.Render = func() (RenderEngine, error) { return engine, nil }
	ctx := context.Background()
	host := "www.example.com"
	if err := db.UpsertSubdomain(ctx, host, []string{"192.0.2.10"}, time.Now(), runID); err != nil {
		t.Fatalf("UpsertSubdomain: %v", err)
	}
	matcher, err := scope.Parse(nil, nil, "example.com")
	if err != nil {
		t.Fatalf("scope.Parse: %v", err)
	}
	decisions := []gate.Decision{{
		Hostname: host, Class: gate.ClassCustomer, Action: gate.ActionFull,
	}}
	progress := Progress{Store: db, RunID: runID}
	if _, err := runner.stageSurface(
		ctx, db, "example.com", runID, progress, decisions, matcher,
	); err != nil {
		t.Fatalf("stageSurface: %v", err)
	}
	pages, err := db.ListPages(ctx, host, 10)
	if err != nil || len(pages) != 1 || !pages[0].Rendered || pages[0].Title != "rendered" {
		t.Fatalf("rendered page row = %+v, err %v", pages, err)
	}
	engine.mu.Lock()
	renders, throttleCalls, closed := len(engine.rendered), engine.throttleCalls, engine.closed
	engine.mu.Unlock()
	if renders != 1 || throttleCalls != 1 || !closed {
		t.Fatalf("engine lifecycle render=%d throttle=%d closed=%v", renders, throttleCalls, closed)
	}
	redirects, err := db.ListDNS(ctx, "redirect", 10)
	if err != nil || len(redirects) != 1 || redirects[0].Value != "other.example.org:443" {
		t.Fatalf("redirect dns rows = %+v, err %v", redirects, err)
	}
	events, _, err := db.ListLogEvents(ctx, store.LogFilter{ServerRunID: &runID, Limit: 100})
	if err != nil {
		t.Fatalf("ListLogEvents: %v", err)
	}
	wantEvents := map[string]string{
		"headless render enabled":         "info",
		"render request budget exhausted": "warn",
		"crawl coverage truncated":        "warn",
		"crawl done":                      "info",
	}
	seen := map[string]int{}
	for _, event := range events {
		if strings.Contains(strings.ToLower(event.Event+" "+event.Detail), "lane") {
			t.Fatalf("server event contains lane wording: %+v", event)
		}
		matched := ""
		for name := range wantEvents {
			if strings.HasSuffix(event.Event, name) {
				matched = name
				break
			}
		}
		if matched != "" {
			seen[matched]++
			if !strings.Contains(event.Event, "["+wantEvents[matched]+"]") {
				t.Fatalf("event %s missing level %s: %s", matched, wantEvents[matched], event.Event)
			}
		}
		if strings.HasSuffix(event.Event, "crawl coverage truncated") &&
			!strings.Contains(event.Detail, "1 render requests over budget") {
			t.Fatalf("truncation detail missing render request count: %q", event.Detail)
		}
	}
	for event := range wantEvents {
		if seen[event] != 1 {
			t.Fatalf("event %s seen %d times, want 1 in %+v", event, seen[event], events)
		}
	}
}
