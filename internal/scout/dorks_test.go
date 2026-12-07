package scout

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

// stubPageFetch answers from a scripted map of responses. Each entry
// is consumed in order per URL prefix, so pagination tests can hand
// out different pages for the same endpoint.
type stubPageFetch struct {
	responses map[string][]stubResponse
	requests  []stubRequest
}

type stubResponse struct {
	status int
	body   string
	err    error
}

type stubRequest struct {
	method string
	rawURL string
	form   url.Values
}

func (s *stubPageFetch) fetch(_ context.Context, method, rawURL string, form url.Values) (int, []byte, error) {
	s.requests = append(s.requests, stubRequest{method: method, rawURL: rawURL, form: form})
	prefix := rawURL
	if idx := strings.IndexAny(prefix, "?"); idx >= 0 {
		prefix = prefix[:idx]
	}
	prefix = strings.TrimSuffix(prefix, "/")
	queue := s.responses[prefix]
	if len(queue) == 0 {
		return http.StatusOK, nil, nil
	}
	response := queue[0]
	s.responses[prefix] = queue[1:]
	return response.status, []byte(response.body), response.err
}

func newStubFetch(responses map[string][]stubResponse) *stubPageFetch {
	return &stubPageFetch{responses: responses}
}

func defaultDorkOptions() DorkOptions {
	return DorkOptions{
		TimeoutSeconds: 30,
		PaceDDG:        4,
		PaceBing:       15,
		MaxPages:       5,
		MaxRequests:    30,
		Dorks:          []string{"site:{domain} -site:www.{domain}"},
	}
}

func collectHostnames(found map[string]struct{}) []string {
	out := make([]string, 0, len(found))
	for hostname := range found {
		out = append(out, hostname)
	}
	return out
}

func TestDorkHostnamesExtractsAndFilters(t *testing.T) {
	body := []byte(`
		visit https://Docs.Example.COM/page and docs.example.com.
		wrapped uddg=https%3A%2F%2Fstaging.example.com%2Flogin
		other https://sub.example.com.evil.io and https://example.org
	`)
	found := dorkHostnames(body, "example.com")
	got := strings.Join(collectHostnames(found), ",")
	for _, want := range []string{"docs.example.com", "staging.example.com"} {
		if !strings.Contains(got, want) {
			t.Fatalf("dorkHostnames missing %q, got %q", want, got)
		}
	}
	// The longer unrelated host is dropped whole: extracting its
	// target-suffixed prefix would record a host we do not own.
	if strings.Contains(got, "example.org") || strings.Contains(got, "evil.io") || strings.Contains(got, "2f") {
		t.Fatalf("dorkHostnames leaked out-of-scope or encoded junk: %q", got)
	}
}

func TestWalkDorkBingPaginatesByOffset(t *testing.T) {
	stub := newStubFetch(map[string][]stubResponse{
		"https://www.bing.com/search": {
			{status: 200, body: `<a href="https://a.example.com">`},
			{status: 200, body: `<a href="https://b.example.com">`},
			{status: 200, body: `<html>nothing here</html>`},
		},
	})
	engine := bingEngine(4)
	opts := defaultDorkOptions()
	hostnames, pages, spent, notes := walkDork(context.Background(), stub.fetch, newPacer(0.001),
		engine, "site:example.com", "example.com", opts, opts.MaxRequests)
	if len(hostnames) != 2 {
		t.Fatalf("expected 2 hostnames, got %v", collectHostnames(hostnames))
	}
	if pages != 3 || spent != 3 {
		t.Fatalf("pages=%d spent=%d, want 3/3 (empty page ends the walk)", pages, spent)
	}
	if len(notes) != 0 {
		t.Fatalf("unexpected notes: %v", notes)
	}
	first, second := stub.requests[0].rawURL, stub.requests[1].rawURL
	if !strings.Contains(first, "first=1") || !strings.Contains(second, "first=21") {
		t.Fatalf("offset did not advance: %q then %q", first, second)
	}
}

func TestWalkDorkDDGPostsFormTokens(t *testing.T) {
	pageOne := `<input type="hidden" name="s" value="20">` +
		`<input type="hidden" name="dc" value="20">` +
		`<input type="hidden" name="vqd" value="4-123">` +
		`<a href="https://docs.example.com">`
	stub := newStubFetch(map[string][]stubResponse{
		"https://html.duckduckgo.com/html": {
			{status: 200, body: pageOne},
			{status: 200, body: `<html>no results</html>`},
		},
	})
	engine := ddgEngine(4)
	opts := defaultDorkOptions()
	hostnames, pages, _, notes := walkDork(context.Background(), stub.fetch, newPacer(0.001),
		engine, "site:example.com", "example.com", opts, opts.MaxRequests)
	if len(hostnames) != 1 || pages != 2 {
		t.Fatalf("hostnames=%v pages=%d, want docs.example.com across 2 pages",
			collectHostnames(hostnames), pages)
	}
	if len(notes) != 0 {
		t.Fatalf("unexpected notes: %v", notes)
	}
	post := stub.requests[1]
	if post.method != http.MethodPost {
		t.Fatalf("page 2 used %s, want POST", post.method)
	}
	if post.form.Get("vqd") != "4-123" || post.form.Get("s") != "20" || post.form.Get("q") != "site:example.com" {
		t.Fatalf("POST form lost tokens: %v", post.form)
	}
}

func TestWalkDorkDDGStopsWhenTokensMissing(t *testing.T) {
	stub := newStubFetch(map[string][]stubResponse{
		"https://html.duckduckgo.com/html": {
			{status: 200, body: `<a href="https://docs.example.com">`},
		},
	})
	engine := ddgEngine(4)
	opts := defaultDorkOptions()
	opts.MaxPages = 3
	_, pages, spent, notes := walkDork(context.Background(), stub.fetch, newPacer(0.001),
		engine, "site:example.com", "example.com", opts, opts.MaxRequests)
	if pages != 1 || spent != 1 {
		t.Fatalf("pages=%d spent=%d, want 1/1", pages, spent)
	}
	if len(notes) != 1 || !strings.Contains(notes[0], "no form tokens") {
		t.Fatalf("expected the no-form-tokens note, got %v", notes)
	}
}

func TestWalkDorkRetriesBlockedPageOnce(t *testing.T) {
	dorkRetryBackoff = time.Millisecond
	stub := newStubFetch(map[string][]stubResponse{
		"https://www.bing.com/search": {
			{status: http.StatusForbidden},
			{status: 200, body: `<a href="https://b.example.com">`},
		},
	})
	engine := bingEngine(15)
	opts := defaultDorkOptions()
	opts.MaxPages = 1
	hostnames, pages, spent, notes := walkDork(context.Background(), stub.fetch, newPacer(0.001),
		engine, "site:example.com", "example.com", opts, opts.MaxRequests)
	if len(hostnames) != 1 || pages != 1 || spent != 2 {
		t.Fatalf("hostnames=%v pages=%d spent=%d, want retry to succeed once",
			collectHostnames(hostnames), pages, spent)
	}
	if len(notes) != 0 {
		t.Fatalf("unexpected notes: %v", notes)
	}
}

func TestWalkDorkStopsAfterSecondBlock(t *testing.T) {
	dorkRetryBackoff = time.Millisecond
	stub := newStubFetch(map[string][]stubResponse{
		"https://html.duckduckgo.com/html": {
			{status: http.StatusAccepted},
			{status: http.StatusAccepted},
		},
	})
	engine := ddgEngine(4)
	opts := defaultDorkOptions()
	opts.MaxPages = 2
	_, pages, spent, notes := walkDork(context.Background(), stub.fetch, newPacer(0.001),
		engine, "site:example.com", "example.com", opts, opts.MaxRequests)
	if pages != 0 || spent != 2 {
		t.Fatalf("pages=%d spent=%d, want two requests and nothing kept", pages, spent)
	}
	if len(notes) != 1 || !strings.Contains(notes[0], "after retry") ||
		!strings.Contains(notes[0], "anomaly page") {
		t.Fatalf("expected the block-after-retry note, got %v", notes)
	}
}

func TestWalkDorkCaptchaUnder200IsABlock(t *testing.T) {
	dorkRetryBackoff = time.Millisecond
	stub := newStubFetch(map[string][]stubResponse{
		"https://www.bing.com/search": {
			{status: 200, body: `<div>please complete the CAPTCHA to continue</div>`},
			{status: 200, body: `<div>please complete the CAPTCHA to continue</div>`},
		},
	})
	engine := bingEngine(15)
	opts := defaultDorkOptions()
	opts.MaxPages = 1
	_, _, _, notes := walkDork(context.Background(), stub.fetch, newPacer(0.001),
		engine, "site:example.com", "example.com", opts, opts.MaxRequests)
	if len(notes) != 1 || !strings.Contains(notes[0], "captcha page") {
		t.Fatalf("expected the captcha-page block note, got %v", notes)
	}
}

func TestWalkDorkTransportErrorKeepsPartialResults(t *testing.T) {
	stub := newStubFetch(map[string][]stubResponse{
		"https://www.bing.com/search": {
			{status: 200, body: `<a href="https://a.example.com">`},
			{err: errors.New("connection reset")},
		},
	})
	engine := bingEngine(15)
	opts := defaultDorkOptions()
	opts.MaxPages = 3
	hostnames, pages, _, notes := walkDork(context.Background(), stub.fetch, newPacer(0.001),
		engine, "site:example.com", "example.com", opts, opts.MaxRequests)
	if len(hostnames) != 1 || pages != 1 {
		t.Fatalf("partial harvest lost: hostnames=%v pages=%d", collectHostnames(hostnames), pages)
	}
	if len(notes) != 1 || !strings.Contains(notes[0], "connection reset") {
		t.Fatalf("expected the transport note, got %v", notes)
	}
}

func TestRunDorkSourceMergesDorksAndHonorsCeiling(t *testing.T) {
	stub := newStubFetch(map[string][]stubResponse{
		"https://www.bing.com/search": {
			{status: 200, body: `<a href="https://a.example.com">`},
			{status: 200, body: `<a href="https://b.example.com">`},
		},
	})
	engine := bingEngine(0.001)
	opts := defaultDorkOptions()
	opts.Dorks = []string{"site:{domain}", "site:staging.{domain}"}
	hostnames, count, err := runDorkSource(context.Background(), stub.fetch, engine, "example.com", opts)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(hostnames) != 2 {
		t.Fatalf("expected both dorks merged, got %v", hostnames)
	}
	if count != 0 {
		t.Fatalf("issuance count is cert-source-only, got %d", count)
	}
	for _, request := range stub.requests {
		if !strings.Contains(request.rawURL, "example.com") {
			t.Fatalf("dork template rendered without the target: %q", request.rawURL)
		}
	}
}

func TestRunDorkSourceCeilingTruncatesSilently(t *testing.T) {
	stub := newStubFetch(map[string][]stubResponse{
		"https://www.bing.com/search": {
			{status: 200, body: `<a href="https://a.example.com">`},
			{status: 200, body: `<a href="https://b.example.com">`},
			{status: 200, body: `<a href="https://c.example.com">`},
		},
	})
	engine := bingEngine(0.001)
	opts := defaultDorkOptions()
	opts.Dorks = []string{"site:{domain}", "site:staging.{domain}"}
	opts.MaxRequests = 1
	_, _, err := runDorkSource(context.Background(), stub.fetch, engine, "example.com", opts)
	if err != nil {
		t.Fatalf("ceiling hit must stay silent, got %v", err)
	}
	if len(stub.requests) != 1 {
		t.Fatalf("ceiling did not bound requests: %d", len(stub.requests))
	}
}

func TestDorkFetchersDisabledWithoutDorks(t *testing.T) {
	if got := dorkFetchers(nil, "example.com", DorkOptions{}); got != nil {
		t.Fatalf("empty dork list must disable the sources, got %d entries", len(got))
	}
}

func TestDorkFetchersRegisterBothEngines(t *testing.T) {
	opts := defaultDorkOptions()
	entries := dorkFetchers(nil, "example.com", opts)
	if len(entries) != 2 {
		t.Fatalf("expected 2 dork sources, got %d", len(entries))
	}
	want := map[string]time.Duration{"duckduckgo": 30 * time.Second, "bing": 30 * time.Second}
	for _, entry := range entries {
		timeout, ok := want[entry.name]
		if !ok {
			t.Fatalf("unexpected source %q", entry.name)
		}
		if entry.timeout != timeout {
			t.Fatalf("source %q carries timeout %v, want %v", entry.name, entry.timeout, timeout)
		}
	}
}

func TestFormTokensReadsAnyAttributeOrder(t *testing.T) {
	body := []byte(`<input value="4-abc" type="hidden" name="vqd">` +
		`<input type="hidden" name="s" value="50">`)
	form := formTokens(body)
	if form.Get("vqd") != "4-abc" || form.Get("s") != "50" {
		t.Fatalf("form tokens lost: %v", form)
	}
}

func TestBlockReasonMatchesEngineSignals(t *testing.T) {
	tests := []struct {
		name    string
		engine  string
		status  int
		body    string
		blocked bool
		reason  string
	}{
		{"ddg anomaly 202", "duckduckgo", http.StatusAccepted, "", true, "anomaly page"},
		{"bing 403", "bing", http.StatusForbidden, "", true, "http 403"},
		{"bing 429", "bing", http.StatusTooManyRequests, "", true, "http 429"},
		{"ddg 403 is transport-shaped", "duckduckgo", http.StatusForbidden, "", false, ""},
		{"captcha under 200", "bing", http.StatusOK, "solve the CAPTCHA", true, "captcha page"},
		{"plain 200", "bing", http.StatusOK, "<html>results</html>", false, ""},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			blocked, reason := blockReason(test.engine, test.status, []byte(test.body))
			if blocked != test.blocked || (blocked && reason != test.reason) {
				t.Fatalf("blockReason(%s, %d) = %v, %q; want %v, %q",
					test.engine, test.status, blocked, reason, test.blocked, test.reason)
			}
		})
	}
}

func TestPacerSpacesRequests(t *testing.T) {
	bucket := newPacer(0.05)
	started := time.Now()
	_ = bucket.bucket.Wait(context.Background())
	_ = bucket.bucket.Wait(context.Background())
	if elapsed := time.Since(started); elapsed < 40*time.Millisecond {
		t.Fatalf("two paced requests completed in %v, pacer did not space them", elapsed)
	}
}
