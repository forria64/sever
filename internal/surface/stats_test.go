package surface

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/forria64/sever/internal/extract"
	"github.com/forria64/sever/internal/fetch"
	"github.com/forria64/sever/internal/signatures"
	"github.com/forria64/sever/internal/store"
)

// statsMiner records Page callbacks and counts Bundles.
type statsMiner struct {
	pages   int
	bundles int
}

func (m *statsMiner) Page(_ context.Context, _ store.Page, _ extract.Harvested) { m.pages++ }
func (m *statsMiner) Bundle(_ context.Context, _, _ string, _ []byte, _ int, _ bool, _ string) {
	m.bundles++
}
func (m *statsMiner) SourceMap(_ context.Context, _ store.SourceMap, _ []byte) {}
func (m *statsMiner) SourceMapAbsent(_ context.Context, _ string)              {}
func (m *statsMiner) TechVersion(_ context.Context, _ store.TechVersion)       {}
func (m *statsMiner) Doc(_ context.Context, _ store.Doc)                       {}

// TestCrawlReportsPerHostStats pins the observability seam: a full
// crawl ends with one OnStats call carrying the real page and bundle
// counts.
func TestCrawlReportsPerHostStats(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<html><body><a href="/page1">x</a><script src="/app.js"></script></body></html>`))
		case "/page1":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<html><body>leaf</body></html>`))
		case "/app.js":
			w.Header().Set("Content-Type", "application/javascript")
			_, _ = w.Write([]byte(`console.log("bundle")`))
		default:
			http.Error(w, "not found", http.StatusNotFound)
		}
	}))
	defer server.Close()

	client := fetch.New(fetch.Config{Timeout: 5 * time.Second, MaxBodyBytes: 1 << 20})
	miner := &statsMiner{}
	var stats []CrawlStats
	crawler := NewCrawler(client, &signatures.Sets{}, Limits{
		MaxDepth: 1, MaxPagesPerHost: 5, MaxLinksPerPage: 10,
		MaxBundles: 5, RatePerSecond: 100, Burst: 10,
	}, miner, nil, 0)
	crawler.OnStats = func(_ context.Context, got CrawlStats) { stats = append(stats, got) }
	truncatedEvents := 0
	crawler.OnTruncated = func(_ context.Context, _ string, _ TruncatedCoverage) {
		truncatedEvents++
	}

	host := extract.URLHost(server.URL)
	if err := crawler.Crawl(context.Background(), host, server.URL+"/"); err != nil {
		t.Fatalf("crawl: %v", err)
	}
	if len(stats) != 1 {
		t.Fatalf("OnStats fired %d times, want exactly one", len(stats))
	}
	if truncatedEvents != 0 {
		t.Fatalf("OnTruncated fired %d times on a full-coverage crawl, want 0", truncatedEvents)
	}
	got := stats[0]
	if got.Host != host {
		t.Fatalf("stats host %q, want %q", got.Host, host)
	}
	if got.Pages != 2 {
		t.Fatalf("stats pages %d, want 2 (seed plus one link)", got.Pages)
	}
	if got.Bundles != 1 {
		t.Fatalf("stats bundles %d, want 1 (the script src)", got.Bundles)
	}
	if got.Elapsed <= 0 {
		t.Fatal("elapsed time not recorded")
	}
	if got.Truncated.any() {
		t.Fatalf("full-coverage crawl must not report truncation: %+v", got.Truncated)
	}
}

// TestCrawlReportsTruncation pins the coverage contract: every budget
// that bit - page, bundle, doc - lands in TruncatedCoverage so the
// jobs layer can warn, and a crawl under budget reports nothing.
func TestCrawlReportsTruncation(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		switch r.URL.Path {
		case "/":
			_, _ = io.WriteString(w, `<html><body>`+
				`<a href="/p1">1</a><a href="/p2">2</a><a href="/p3">3</a>`+
				`<a href="/report.pdf">pdf</a><a href="/doc.docx">doc</a>`+
				`<script src="/b1.js"></script><script src="/b2.js"></script>`+
				`</body></html>`)
		case "/p1", "/p2", "/p3":
			_, _ = io.WriteString(w, `<html><body>leaf</body></html>`)
		case "/b1.js", "/b2.js":
			w.Header().Set("Content-Type", "application/javascript")
			_, _ = io.WriteString(w, `console.log("bundle")`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	client := fetch.New(fetch.Config{Timeout: 5 * time.Second, MaxBodyBytes: 1 << 20})
	miner := &statsMiner{}
	var stats []CrawlStats
	type truncEvent struct {
		host      string
		truncated TruncatedCoverage
	}
	var events []truncEvent
	crawler := NewCrawler(client, &signatures.Sets{}, Limits{
		MaxDepth: 1, MaxPagesPerHost: 2, MaxLinksPerPage: 10,
		MaxBundles: 1, MaxDocPaths: 0, RatePerSecond: 100, Burst: 10,
	}, miner, nil, 0)
	crawler.OnStats = func(_ context.Context, got CrawlStats) { stats = append(stats, got) }
	crawler.OnTruncated = func(_ context.Context, gotHost string, truncated TruncatedCoverage) {
		events = append(events, truncEvent{host: gotHost, truncated: truncated})
	}

	host := extract.URLHost(server.URL)
	if err := crawler.Crawl(context.Background(), host, server.URL+"/"); err != nil {
		t.Fatalf("crawl: %v", err)
	}
	if len(stats) != 1 {
		t.Fatalf("OnStats fired %d times, want one", len(stats))
	}
	t1 := stats[0].Truncated
	if len(events) != 1 || events[0].host != host || events[0].truncated != t1 {
		t.Fatalf("OnTruncated events = %+v, want one for %s with %+v", events, host, t1)
	}
	// Page budget 2: root + /p1 fetched in BFS order; the queue still
	// holds /p2, /p3, /report.pdf, and /doc.docx - the two bundle
	// scripts never enter the crawl queue, they are mined inline.
	if t1.Queued != 4 {
		t.Fatalf("queued over budget %d, want 4", t1.Queued)
	}
	// Bundle budget 1 of 2: one unmined.
	if t1.Bundles != 1 {
		t.Fatalf("unmined bundles %d, want 1", t1.Bundles)
	}
	// Doc budget 0: both extension-bearing links unprobed.
	if t1.Docs != 2 {
		t.Fatalf("unprobed docs %d, want 2", t1.Docs)
	}
}

// TestCrawlDepthBlockedCounted pins the depth contract: links on a
// page beyond the depth guard count as depth-blocked coverage loss,
// not silently dropped.
func TestCrawlDepthBlockedCounted(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		switch r.URL.Path {
		case "/":
			_, _ = io.WriteString(w, `<html><body><a href="/mid">mid</a></body></html>`)
		case "/mid":
			_, _ = io.WriteString(w, `<html><body><a href="/deep">deep</a></body></html>`)
		case "/deep":
			_, _ = io.WriteString(w, `<html><body>deep</body></html>`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	client := fetch.New(fetch.Config{Timeout: 5 * time.Second, MaxBodyBytes: 1 << 20})
	miner := &statsMiner{}
	var stats []CrawlStats
	crawler := NewCrawler(client, &signatures.Sets{}, Limits{
		MaxDepth: 1, MaxPagesPerHost: 10, MaxLinksPerPage: 10,
		RatePerSecond: 100, Burst: 10,
	}, miner, nil, 0)
	crawler.OnStats = func(_ context.Context, got CrawlStats) { stats = append(stats, got) }

	if err := crawler.Crawl(context.Background(), extract.URLHost(server.URL), server.URL+"/"); err != nil {
		t.Fatalf("crawl: %v", err)
	}
	// /mid is depth 1: its /deep link hits the depth guard.
	if len(stats) != 1 || stats[0].Truncated.DepthBlocked != 1 {
		t.Fatalf("depth-blocked = %+v, want exactly 1", stats[0].Truncated)
	}
}

func (m *statsMiner) Cat(_ context.Context, _ store.CatRow) {}

// TestCrawlCountsDuplicateDocLinksOnce pins the unique-doc accounting:
// the same document linked from several pages counts as one unprobed
// candidate, not once per page.
func TestCrawlCountsDuplicateDocLinksOnce(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		switch r.URL.Path {
		case "/":
			_, _ = io.WriteString(w, `<html><body>`+
				`<a href="/p1">p1</a><a href="/report.pdf">pdf</a></body></html>`)
		case "/p1":
			_, _ = io.WriteString(w, `<html><body>`+
				`<a href="/report.pdf">pdf</a></body></html>`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	client := fetch.New(fetch.Config{Timeout: 5 * time.Second, MaxBodyBytes: 1 << 20})
	miner := &statsMiner{}
	var stats []CrawlStats
	crawler := NewCrawler(client, &signatures.Sets{}, Limits{
		MaxDepth: 2, MaxPagesPerHost: 3, MaxLinksPerPage: 10,
		MaxDocPaths: 0, RatePerSecond: 100, Burst: 10,
	}, miner, nil, 0)
	crawler.OnStats = func(_ context.Context, got CrawlStats) { stats = append(stats, got) }

	if err := crawler.Crawl(context.Background(), extract.URLHost(server.URL), server.URL+"/"); err != nil {
		t.Fatalf("crawl: %v", err)
	}
	if len(stats) != 1 || stats[0].Truncated.Docs != 1 {
		t.Fatalf("duplicate doc links overcounted: %+v", stats)
	}
}
