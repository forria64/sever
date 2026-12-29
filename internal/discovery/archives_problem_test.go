package discovery

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

// stubArchiveServer answers every archive source with a payload each
// fetcher can decode: wayback gets a JSON array, OTX a url_list
// object, urlscan a results object, and CommonCrawl a collection list.
// The handler records the urlscan query for the single-prefix pin.
func stubArchiveServer(query *string) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Query().Get("q") != "":
			*query = r.URL.Query().Get("q")
			_, _ = w.Write([]byte(`{"results":[],"has_more":false,"search_after":""}`))
		case strings.Contains(r.URL.Path, "url_list"):
			_, _ = w.Write([]byte(`{"url_list":[],"has_next":false}`))
		case strings.Contains(r.URL.Path, "collinfo"), strings.Contains(r.URL.Path, "-index"):
			_, _ = w.Write([]byte(`[{"id":"CC-MAIN-2026-01"}]`))
		default:
			_, _ = w.Write([]byte(`[["original"],["https://example.com/one"]]`))
		}
	}))
}

// swapEndpoints points every archive source at one server URL and
// restores the originals at cleanup.
func swapEndpoints(t *testing.T, url string) {
	t.Helper()
	origWayback, origCC, origUrlscan := waybackEndpoint, ccEndpoint, urlscanEndpoint
	waybackEndpoint, ccEndpoint, urlscanEndpoint = url, url, url
	t.Cleanup(func() {
		waybackEndpoint, ccEndpoint, urlscanEndpoint = origWayback, origCC, origUrlscan
	})
}

// TestURLScanQueryBuildsSingleDomainPrefix pins the malformed-query
// fix: the search endpoint must carry one "domain:" prefix, not two.
func TestURLScanQueryBuildsSingleDomainPrefix(t *testing.T) {
	var gotQuery string
	server := stubArchiveServer(&gotQuery)
	defer server.Close()
	swapEndpoints(t, server.URL)

	client := &http.Client{Timeout: 5 * time.Second}
	pull, err := RunArchives(context.Background(), client, "example.com", 1000,
		ArchiveOptions{TimeoutSeconds: 5, Workers: 4})
	if err != nil {
		t.Fatalf("RunArchives: %v", err)
	}
	if gotQuery != "domain:example.com" {
		t.Fatalf("urlscan query %q, want exactly one domain prefix", gotQuery)
	}
	if len(pull.Problems) != 0 {
		t.Fatalf("healthy stub must not report problems: %v", pull.Problems)
	}
}

// TestCommonCrawlQueryCarriesDomainAndOutput pins the Common Crawl
// Index API contract: the index endpoint needs the url, matchType,
// and output query parameters, not a bare path that answers 400.
func TestCommonCrawlQueryCarriesDomainAndOutput(t *testing.T) {
	var gotPath string
	var gotQuery url.Values
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(r.URL.Path, "collinfo") {
			_, _ = w.Write([]byte(`[{"id":"CC-MAIN-2026-01"}]`))
			return
		}
		gotPath = r.URL.Path
		gotQuery = r.URL.Query()
		_, _ = w.Write([]byte("{\"url\":\"https://example.com/one\"}\n"))
	}))
	defer server.Close()
	swapEndpoints(t, server.URL)

	client := &http.Client{Timeout: 5 * time.Second}
	urls, err := fetchCommonCrawl(context.Background(), client, "example.com", 10)
	if err != nil {
		t.Fatalf("fetchCommonCrawl: %v", err)
	}
	if len(urls) != 1 || urls[0] != "https://example.com/one" {
		t.Fatalf("urls = %v, want one example URL", urls)
	}
	if !strings.HasSuffix(gotPath, "/CC-MAIN-2026-01-index") {
		t.Fatalf("index path %q, want the collection index endpoint", gotPath)
	}
	if gotQuery.Get("url") != "example.com" {
		t.Fatalf("url query = %q, want example.com", gotQuery.Get("url"))
	}
	if gotQuery.Get("matchType") != "domain" {
		t.Fatalf("matchType query = %q, want domain", gotQuery.Get("matchType"))
	}
	if gotQuery.Get("output") != "json" {
		t.Fatalf("output query = %q, want json", gotQuery.Get("output"))
	}
}

// TestRunArchivesSurfacesSourceProblems pins the observability rule: a
// failing source lands in ArchivePull.Problems named by source.
func TestRunArchivesSurfacesSourceProblems(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "rate limited", http.StatusTooManyRequests)
	}))
	defer server.Close()
	swapEndpoints(t, server.URL)

	client := &http.Client{Timeout: 5 * time.Second}
	pull, err := RunArchives(context.Background(), client, "example.com", 1000,
		ArchiveOptions{TimeoutSeconds: 5, Workers: 4})
	if err != nil {
		t.Fatalf("RunArchives: %v", err)
	}
	if len(pull.Problems) == 0 {
		t.Fatal("failing sources must surface as problems")
	}
	sawWayback := false
	for _, problem := range pull.Problems {
		if strings.Contains(problem, "wayback") {
			sawWayback = true
		}
	}
	if !sawWayback {
		t.Fatalf("wayback failure not named: %v", pull.Problems)
	}
}
