package surface

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/forria/sever/internal/fetch"
	"github.com/forria/sever/internal/signatures"
	"github.com/forria/sever/internal/store"
)

// statsMiner records Page callbacks and counts Bundles.
type statsMiner struct {
	pages   int
	bundles int
}

func (m *statsMiner) Page(_ context.Context, _ store.Page, _ Harvested) { m.pages++ }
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

	host := URLHost(server.URL)
	if err := crawler.Crawl(context.Background(), host, server.URL+"/"); err != nil {
		t.Fatalf("crawl: %v", err)
	}
	if len(stats) != 1 {
		t.Fatalf("OnStats fired %d times, want exactly one", len(stats))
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
}

func (m *statsMiner) Cat(_ context.Context, _ store.CatRow) {}
