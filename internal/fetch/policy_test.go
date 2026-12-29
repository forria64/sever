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
	if !strings.Contains(err.Error(), "https://") || !strings.Contains(err.Error(), "http://") {
		t.Fatalf("downgrade error must name both schemes: %v", err)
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
// provider supplies headers only for matching hosts and a nil provider
// stays inert.
func TestSetIdentityHeadersAppliesAndGates(t *testing.T) {
	build := func(host string) *http.Request {
		req, err := http.NewRequest(http.MethodGet, "https://"+host+"/", nil)
		if err != nil {
			t.Fatal(err)
		}
		return req
	}
	client := &Client{headerProvider: func(host string) []Header {
		if host == "target.example.com" {
			return []Header{{Name: "X-HackerOne-Research", Value: "h1username"}}
		}
		return nil
	}}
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

	inert := &Client{}
	req = build("target.example.com")
	inert.setIdentityHeaders(req)
	if req.Header.Get("X-HackerOne-Research") != "" {
		t.Fatal("nil provider must stay inert")
	}

	noHeaders := &Client{headerProvider: func(string) []Header { return nil }}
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
		HeaderProvider: func(string) []Header {
			return []Header{{Name: "X-HackerOne-Research", Value: "h1username"}}
		},
	})
	if got := echo(ride); got != "h1username" {
		t.Fatalf("New must wire identity headers onto requests: got %q", got)
	}
	bare := New(Config{UserAgent: "sever-test", Timeout: 5 * time.Second, MaxBodyBytes: 4096})
	if got := echo(bare); got != "" {
		t.Fatalf("client without headers must send none: got %q", got)
	}
}

func TestIdentityHeadersRideSameHostRedirect(t *testing.T) {
	var finalHeader string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/start" {
			http.Redirect(w, r, "/final", http.StatusFound)
			return
		}
		finalHeader = r.Header.Get("X-HackerOne-Research")
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(server.Close)
	client := New(Config{
		UserAgent: "sever-test", Timeout: 5 * time.Second, MaxBodyBytes: 4096,
		MaxRedirectHops: 5,
		HeaderProvider: func(string) []Header {
			return []Header{{Name: "X-HackerOne-Research", Value: "h1username"}}
		},
	})
	if _, err := client.Get(context.Background(), server.URL+"/start"); err != nil {
		t.Fatalf("Get: %v", err)
	}
	if finalHeader != "h1username" {
		t.Fatalf("header lost across same-host redirect: %q", finalHeader)
	}
}

// TestTargetSetHeadersForHost pins the per-target header lookup: a
// live target's apex and allowed subdomains get a copy of its headers,
// allowed CIDR addresses get headers, blocked or foreign hosts get
// none, ambiguous IP matches fail closed, and removal clears the entry.
func TestTargetSetHeadersForHost(t *testing.T) {
	targets := NewTargetSet()
	headers := []Header{{Name: "X-HackerOne-Research", Value: "h1username"}}
	allowed := func(host string) bool {
		return host == "example.com" ||
			(host != "blocked.example.com" && strings.HasSuffix(host, ".example.com")) ||
			host == "192.0.2.9"
	}
	targets.Add("example.com", headers, allowed)
	for _, host := range []string{"example.com", "shop.example.com", "SHOP.example.com", "shop.EXAMPLE.com", "192.0.2.9"} {
		got := targets.HeadersForHost(host)
		if len(got) != 1 || got[0] != headers[0] {
			t.Fatalf("live target must return headers for %q: %+v", host, got)
		}
	}
	for _, host := range []string{"blocked.example.com", "other.org", "notexample.com", "192.0.2.10"} {
		if got := targets.HeadersForHost(host); len(got) != 0 {
			t.Fatalf("host %q must not receive headers: %+v", host, got)
		}
	}
	headers[0].Value = "mutated"
	if got := targets.HeadersForHost("example.com"); got[0].Value != "h1username" {
		t.Fatalf("TargetSet must copy registered headers: %+v", got)
	}
	targets.Add("inert.example", headers, nil)
	if got := targets.HeadersForHost("inert.example"); len(got) != 0 {
		t.Fatalf("nil predicate must stay inert: %+v", got)
	}
	targets.Add("other.example", []Header{{Name: "X-Other", Value: "other"}}, func(host string) bool {
		return host == "192.0.2.9"
	})
	if got := targets.HeadersForHost("192.0.2.9"); len(got) != 0 {
		t.Fatalf("ambiguous IP match must fail closed: %+v", got)
	}
	targets.Remove("example.com")
	if got := targets.HeadersForHost("shop.example.com"); len(got) != 0 {
		t.Fatalf("removed apex must return no headers: %+v", got)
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

// An http-to-https upgrade on the same host is a same-host redirect and
// must be followed.
func TestSameHostSchemeUpgradeFollows(t *testing.T) {
	via := []*http.Request{{Method: http.MethodGet, URL: func() *url.URL {
		u, _ := url.Parse("http://example.com/start")
		return u
	}()}}
	req, err := http.NewRequest(http.MethodGet, "https://example.com/next", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := redirectPolicy(req, via, 5); err != nil {
		t.Fatalf("same-host scheme upgrade must follow: %v", err)
	}
}

// A downgrade after a same-host upgrade compares against the previous
// hop, not the original URL.
func TestSameHostDowngradeAfterUpgradeRefused(t *testing.T) {
	via := []*http.Request{
		{Method: http.MethodGet, URL: func() *url.URL {
			u, _ := url.Parse("http://example.com/start")
			return u
		}()},
		{Method: http.MethodGet, URL: func() *url.URL {
			u, _ := url.Parse("https://example.com/middle")
			return u
		}()},
	}
	req, err := http.NewRequest(http.MethodGet, "http://example.com/next", nil)
	if err != nil {
		t.Fatal(err)
	}
	err = redirectPolicy(req, via, 5)
	if !errors.Is(err, ErrCrossHostRedirect) {
		t.Fatalf("downgrade after upgrade error = %v, want ErrCrossHostRedirect", err)
	}
}
