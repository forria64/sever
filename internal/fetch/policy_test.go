package fetch

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func testServer(t *testing.T, handler http.HandlerFunc) (*httptest.Server, *Client) {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	client := New(Config{
		UserAgent:       "sever-test",
		Timeout:         5 * time.Second,
		MaxBodyBytes:    64,
		MaxRedirectHops: 5,
	})
	return server, client
}

func TestSameHostRedirectFollowed(t *testing.T) {
	var hits int
	server, client := testServer(t, func(w http.ResponseWriter, r *http.Request) {
		hits++
		if r.URL.Path == "/start" {
			http.Redirect(w, r, "/next", http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("landing"))
	})
	result, err := client.Get(context.Background(), server.URL+"/start")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if result.StatusCode != 200 || hits != 2 {
		t.Fatalf("same-host redirect not followed: %+v hits=%d", result, hits)
	}
	if !strings.HasSuffix(result.FinalURL, "/next") {
		t.Fatalf("final url wrong: %q", result.FinalURL)
	}
}

func TestCrossHostRedirectNotFollowed(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
	t.Cleanup(target.Close)

	server, client := testServer(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusFound)
	})
	_, err := client.Get(context.Background(), server.URL+"/")
	if err == nil {
		t.Fatal("cross-host redirect must error")
	}
	if !errors.Is(err, ErrCrossHostRedirect) {
		t.Fatalf("wrong error: %v", err)
	}
	// The structured extraction: the target host rides the error
	// (host:port form, no scheme, per the redirect policy's record).
	parsedTarget, parseErr := url.Parse(target.URL)
	if parseErr != nil {
		t.Fatal(parseErr)
	}
	targetHost, ok := RedirectTarget(err)
	if !ok {
		t.Fatalf("RedirectTarget failed on %v", err)
	}
	if targetHost != parsedTarget.Host {
		t.Fatalf("redirect target %q, want %q", targetHost, parsedTarget.Host)
	}
	// A non-redirect error never extracts.
	_, ok = RedirectTarget(errors.New("unrelated failure"))
	if ok {
		t.Fatal("unrelated error must not extract a redirect target")
	}
	_, ok = RedirectTarget(nil)
	if ok {
		t.Fatal("nil error must not extract a redirect target")
	}
}

// TestSameHostSchemeDowngradeIsNotRedirectTarget pins the downgrade
// distinction: an https-to-http hop stays refused under the redirect
// sentinel, but it never left the host and must not surface as a
// cross-host redirect destination.
func TestSameHostSchemeDowngradeIsNotRedirectTarget(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://"+r.Host+"/plain", http.StatusFound)
	}))
	t.Cleanup(server.Close)
	client := New(Config{
		UserAgent:       "sever-test",
		Timeout:         5 * time.Second,
		MaxBodyBytes:    64,
		MaxRedirectHops: 5,
	})
	client.HTTP.Transport = server.Client().Transport
	_, err := client.Get(context.Background(), server.URL+"/start")
	if err == nil {
		t.Fatal("scheme downgrade must be refused")
	}
	if !errors.Is(err, ErrCrossHostRedirect) {
		t.Fatalf("downgrade must surface the redirect sentinel: %v", err)
	}
	if target, ok := RedirectTarget(err); ok {
		t.Fatalf("same-host downgrade reported as cross-host target %q", target)
	}
}

func TestSelfRedirectSurfacesSentinel(t *testing.T) {
	server, client := testServer(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/loop", http.StatusFound)
	})
	_, err := client.Get(context.Background(), server.URL+"/loop")
	if err == nil {
		t.Fatal("self redirect must error")
	}
	if !errors.Is(err, ErrSelfRedirect) {
		t.Fatalf("wrong error: %v", err)
	}
}

func TestBodyCapTruncates(t *testing.T) {
	server, client := testServer(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(make([]byte, 200))
	})
	result, err := client.Get(context.Background(), server.URL+"/big")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if len(result.Body) != 64 {
		t.Fatalf("cap not applied: len=%d", len(result.Body))
	}
}

func TestGetNoFollowRecordsLocation(t *testing.T) {
	server, client := testServer(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/elsewhere", http.StatusFound)
	})
	result, err := client.GetNoFollow(context.Background(), server.URL+"/hop")
	if err != nil {
		t.Fatalf("GetNoFollow: %v", err)
	}
	// The Location header resolves against the request URL, so the
	// recorded target is absolute and host comparisons on it are safe.
	if result.StatusCode != 302 || result.RedirectedTo != server.URL+"/elsewhere" {
		t.Fatalf("redirect not recorded as absolute: %+v", result)
	}
}

func TestContentTyping(t *testing.T) {
	if !IsHTML("text/html; charset=utf-8") {
		t.Fatal("text/html must be html")
	}
	if !IsHTML("application/xhtml+xml") {
		t.Fatal("xhtml must be html")
	}
	if IsHTML("application/json") {
		t.Fatal("json must not be html")
	}
}

func TestRedirectHopsCapped(t *testing.T) {
	var hits int
	server, client := testServer(t, func(w http.ResponseWriter, r *http.Request) {
		hits++
		http.Redirect(w, r, "/hop", http.StatusFound)
	})
	_, err := client.Get(context.Background(), server.URL+"/hop")
	if err == nil {
		t.Fatal("hop cap must trip")
	}
	if !errors.Is(err, ErrSelfRedirect) {
		t.Fatalf("hop cap must surface the self-redirect sentinel: %v", err)
	}
}

// TestSetIdentityHeadersAppliesAndGates pins the helper directly: the
// headers attach when the predicate passes the URL's hostname and are
// absent otherwise, with a nil predicate or empty header list inert.
func TestSetIdentityHeadersAppliesAndGates(t *testing.T) {
	newClient := func(headers []Header, predicate func(string) bool) *Client {
		return &Client{headers: headers, hostPredicate: predicate}
	}
	build := func(host string) *http.Request {
		req, err := http.NewRequest(http.MethodGet, "https://"+host+"/", nil)
		if err != nil {
			t.Fatal(err)
		}
		return req
	}

	client := newClient([]Header{{Name: "X-HackerOne-Research", Value: "h1username"}},
		func(host string) bool { return host == "target.example.com" })
	req := build("target.example.com")
	client.setIdentityHeaders(req)
	if req.Header.Get("X-HackerOne-Research") != "h1username" {
		t.Fatal("in-scope host must carry the header")
	}

	req = build("nvd.example.org")
	client.setIdentityHeaders(req)
	if req.Header.Get("X-HackerOne-Research") != "" {
		t.Fatal("third-party host must not carry the header")
	}

	inert := newClient([]Header{{Name: "X-HackerOne-Research", Value: "h1username"}}, nil)
	req = build("target.example.com")
	inert.setIdentityHeaders(req)
	if req.Header.Get("X-HackerOne-Research") != "" {
		t.Fatal("nil predicate must stay inert")
	}

	noHeaders := newClient(nil, func(string) bool { return true })
	req = build("target.example.com")
	noHeaders.setIdentityHeaders(req)
	if req.Header.Get("X-HackerOne-Research") != "" {
		t.Fatal("empty header list must stay inert")
	}
}

// TestIdentityHeadersRideThroughNew pins the production wiring: a
// client built by New attaches the configured header on a predicate
// pass, so a New that drops the headers or hostPredicate fields fails
// here instead of silencing identity traffic in production.
func TestIdentityHeadersRideThroughNew(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(r.Header.Get("X-HackerOne-Research")))
	}))
	t.Cleanup(server.Close)
	echo := func(client *Client) string {
		result, err := client.Get(context.Background(), server.URL+"/")
		if err != nil {
			t.Fatalf("Get: %v", err)
		}
		return string(result.Body)
	}
	ride := New(Config{
		UserAgent: "sever-test", Timeout: 5 * time.Second, MaxBodyBytes: 4096,
		Headers:             []Header{{Name: "X-HackerOne-Research", Value: "h1username"}},
		HeaderHostPredicate: func(string) bool { return true },
	})
	if got := echo(ride); got != "h1username" {
		t.Fatalf("New must wire identity headers onto requests: got %q", got)
	}
	bare := New(Config{UserAgent: "sever-test", Timeout: 5 * time.Second, MaxBodyBytes: 4096})
	if got := echo(bare); got != "" {
		t.Fatalf("client without headers must send none: got %q", got)
	}
}

// TestTargetSetCoversHost pins the apex membership: a live target's
// apex and subdomains pass, foreign hosts and unparseable hosts fail,
// and removal clears membership.
func TestTargetSetCoversHost(t *testing.T) {
	targets := NewTargetSet()
	targets.Add("example.com")
	for _, host := range []string{"example.com", "shop.example.com"} {
		if !targets.CoversHost(host) {
			t.Fatalf("live target must cover %q", host)
		}
	}
	for _, host := range []string{"other.org", "notexample.com"} {
		if targets.CoversHost(host) {
			t.Fatalf("foreign host %q must not be covered", host)
		}
	}
	// An IP literal yields a pseudo-apex ("2.9" under the PSL implicit
	// star rule) that no target registers, so it never qualifies.
	if targets.CoversHost("192.0.2.9") {
		t.Fatal("IP literal must never be covered")
	}
	// Case preservation in the derived apex must not break the lookup.
	if !targets.CoversHost("SHOP.example.com") {
		t.Fatal("uppercase host must still resolve to the registered apex")
	}
	// A mixed-case apex must find the register too: the caller
	// lowercases the host before deriving the apex.
	if !targets.CoversHost("shop.EXAMPLE.com") {
		t.Fatal("mixed-case apex must still resolve to the registered apex")
	}
	targets.Remove("example.com")
	if targets.CoversHost("shop.example.com") {
		t.Fatal("removed apex must no longer be covered")
	}
}

// check: an https-to-http redirect on the same host is a downgrade and
// is recorded, never followed. The policy function runs directly with
// synthetic URLs because a test server cannot serve https.
func TestSameHostSchemeDowngradeRefused(t *testing.T) {
	req, err := http.NewRequest(http.MethodGet, "http://example.com/next", nil)
	if err != nil {
		t.Fatal(err)
	}
	via := []*http.Request{
		{Method: http.MethodGet, URL: func() *url.URL {
			u, _ := url.Parse("https://example.com/start")
			return u
		}()},
	}
	err = redirectPolicy(req, via, 5)
	if err == nil {
		t.Fatal("https-to-http same-host downgrade must not be followed")
	}
	if !errors.Is(err, ErrCrossHostRedirect) {
		t.Fatalf("downgrade must surface the cross-host sentinel: %v", err)
	}
	// The same scheme on both sides still follows.
	req.URL, _ = url.Parse("https://example.com/next")
	if err := redirectPolicy(req, via, 5); err != nil {
		t.Fatalf("same-host same-scheme redirect must follow: %v", err)
	}
}
