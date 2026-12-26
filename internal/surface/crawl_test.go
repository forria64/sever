package surface

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/forria64/sever/internal/extract"
	"github.com/forria64/sever/internal/fetch"
	"github.com/forria64/sever/internal/render"
	"github.com/forria64/sever/internal/signatures"
)

// TestCrawlResolvesRedirectedPageAgainstFinalURL pins the static
// harvest base: a same-host redirect lands the response on a terminal
// URL, and relative links and page params must resolve against it.
func TestCrawlResolvesRedirectedPageAgainstFinalURL(t *testing.T) {
	const finalURL = "/en/home?locale=en"
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/start":
			http.Redirect(w, r, finalURL, http.StatusFound)
		case "/en/home":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<html><body><a href="about">about</a></body></html>`))
		case "/en/about":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<html><body>about</body></html>`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer target.Close()

	miner := &renderMiner{}
	client := fetch.New(fetch.Config{
		Timeout: 5 * time.Second, MaxBodyBytes: 1 << 20, MaxRedirectHops: 5,
	})
	crawler := NewCrawler(client, &signatures.Sets{}, Limits{
		MaxDepth: 1, MaxPagesPerHost: 5, MaxLinksPerPage: 10,
		RatePerSecond: 100, Burst: 10,
	}, miner, nil, 0)
	if err := crawler.Crawl(context.Background(), extract.URLHost(target.URL), target.URL+"/start"); err != nil {
		t.Fatalf("Crawl: %v", err)
	}
	if len(miner.pages) == 0 {
		t.Fatal("no page rows delivered")
	}

	root := miner.pages[0]
	if root.URL != target.URL+"/start" {
		t.Fatalf("root page URL %q, want the requested URL", root.URL)
	}
	wantLink := target.URL + "/en/about"
	foundLink := false
	for _, link := range miner.harvests[0].Links {
		if link == wantLink {
			foundLink = true
		}
		if link == target.URL+"/about" {
			t.Fatalf("relative link resolved against the requested URL: %v", miner.harvests[0].Links)
		}
	}
	if !foundLink {
		t.Fatalf("links = %v, want %s", miner.harvests[0].Links, wantLink)
	}
	foundParam := false
	for _, param := range root.Params {
		if param.Name == "locale" && param.Location == extract.ParamLocationQuery {
			foundParam = true
		}
	}
	if !foundParam {
		t.Fatalf("final URL query param missing from page params: %+v", root.Params)
	}
}

// TestCrawlSharedThrottlePacesStaticFetches pins the shared pacing
// seam: when the render engine's throttle is wired, the static crawl's
// requests draw from the same host bucket instead of a fresh local one.
func TestCrawlSharedThrottlePacesStaticFetches(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html><body>ok</body></html>`))
	}))
	defer target.Close()

	shared := render.NewThrottle(0.001, 1, 0)
	key := render.HostKey(target.URL + "/")
	if key == "" {
		t.Fatal("empty host key")
	}
	if err := shared.Wait(context.Background(), key); err != nil {
		t.Fatalf("prime throttle: %v", err)
	}

	client := fetch.New(fetch.Config{Timeout: 5 * time.Second, MaxBodyBytes: 1 << 20})
	crawler := NewCrawler(client, &signatures.Sets{}, Limits{
		MaxDepth: 1, MaxPagesPerHost: 3, RatePerSecond: 100, Burst: 10,
	}, &renderMiner{}, nil, 0)
	crawler.SharedThrottle = shared
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if err := crawler.Crawl(ctx, extract.URLHost(target.URL), target.URL+"/"); err == nil {
		t.Fatal("crawl ignored the shared render throttle")
	}
}

// TestCrawlSharedThrottlePacesRobotsFetch pins that the robots.txt
// fetch draws from the shared host bucket too: a primed bucket blocks
// robots before any request reaches the host.
func TestCrawlSharedThrottlePacesRobotsFetch(t *testing.T) {
	var requests atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html><body>ok</body></html>`))
	}))
	defer target.Close()

	shared := render.NewThrottle(0.001, 1, 0)
	key := render.HostKey(target.URL + "/")
	if key == "" {
		t.Fatal("empty host key")
	}
	if err := shared.Wait(context.Background(), key); err != nil {
		t.Fatalf("prime throttle: %v", err)
	}

	client := fetch.New(fetch.Config{Timeout: 5 * time.Second, MaxBodyBytes: 1 << 20})
	crawler := NewCrawler(client, &signatures.Sets{}, Limits{
		MaxDepth: 1, MaxPagesPerHost: 3, RatePerSecond: 100, Burst: 10,
	}, &renderMiner{}, nil, 0)
	crawler.SharedThrottle = shared
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if err := crawler.Crawl(ctx, extract.URLHost(target.URL), target.URL+"/"); err == nil {
		t.Fatal("robots fetch ignored the shared render throttle")
	}
	if requests.Load() != 0 {
		t.Fatalf("robots fetch reached the host despite the shared throttle: %d requests", requests.Load())
	}
}
