package render

import (
	"context"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/mxschmitt/playwright-go"

	"github.com/forria64/sever/internal/fetch"
)

// playwrightAbortCodes is the Route.abort error-code vocabulary the
// Playwright driver accepts. Any other code makes the driver throw and
// leaves the route unhandled, so the stub rejects it loudly.
var playwrightAbortCodes = map[string]bool{
	"aborted": true, "accessdenied": true, "addressunreachable": true,
	"blockedbyclient": true, "blockedbyresponse": true,
	"connectionaborted": true, "connectionclosed": true,
	"connectionfailed": true, "connectionrefused": true,
	"connectionreset": true, "internetdisconnected": true,
	"namenotresolved": true, "timedout": true, "failed": true,
}

// stubRequest is the test double for playwright.Request: it serves
// the fixed request URL, navigation flag, and headers the handler
// reads. Every unused member panics.
type stubRequest struct {
	url          string
	method       string
	isNavigation bool
	headers      map[string]string
}

func (s *stubRequest) URL() string { return s.url }
func (s *stubRequest) Method() string {
	if s.method == "" {
		return http.MethodGet
	}
	return s.method
}
func (s *stubRequest) AllHeaders() (map[string]string, error) {
	return s.headers, nil
}
func (s *stubRequest) Failure() error { panic("unexpected Failure call") }
func (s *stubRequest) Frame() playwright.Frame {
	panic("unexpected Frame call")
}
func (s *stubRequest) Headers() map[string]string { panic("unexpected Headers call") }
func (s *stubRequest) HeadersArray() ([]playwright.NameValue, error) {
	panic("unexpected HeadersArray call")
}
func (s *stubRequest) HeaderValue(string) (string, error) {
	panic("unexpected HeaderValue call")
}
func (s *stubRequest) IsNavigationRequest() bool { return s.isNavigation }
func (s *stubRequest) PostData() (string, error) { panic("unexpected PostData call") }
func (s *stubRequest) PostDataBuffer() ([]byte, error) {
	panic("unexpected PostDataBuffer call")
}
func (s *stubRequest) PostDataJSON(any) error { panic("unexpected PostDataJSON call") }
func (s *stubRequest) RedirectedFrom() playwright.Request {
	panic("unexpected RedirectedFrom call")
}
func (s *stubRequest) RedirectedTo() playwright.Request {
	panic("unexpected RedirectedTo call")
}
func (s *stubRequest) ResourceType() string { panic("unexpected ResourceType call") }
func (s *stubRequest) Response() (playwright.Response, error) {
	panic("unexpected Response call")
}
func (s *stubRequest) ExistingResponse() (playwright.Response, error) {
	panic("unexpected ExistingResponse call")
}
func (s *stubRequest) Sizes() (*playwright.RequestSizesResult, error) {
	panic("unexpected Sizes call")
}
func (s *stubRequest) Timing() *playwright.RequestTiming {
	panic("unexpected Timing call")
}

var _ playwright.Request = (*stubRequest)(nil)

// stubRoute is the test double for playwright.Route: it records the
// terminal action the handler took and serves a fixed request URL.
// Every unused interface member panics: the handler under test only
// touches Request, Abort, and Fulfill, so an unexpected call is a
// test bug, not behavior.
type stubRoute struct {
	url              string
	method           string
	navigation       bool
	headers          map[string]string
	aborted          bool
	abortCode        string
	fulfilled        bool
	fulfilledCode    int
	fulfilledBody    []byte
	fulfilledType    string
	contentTypeSet   bool
	fulfilledHeaders map[string]string
}

func (s *stubRoute) Request() playwright.Request {
	return &stubRequest{
		url: s.url, method: s.method, isNavigation: s.navigation,
		headers: s.headers,
	}
}
func (s *stubRoute) Continue(...playwright.RouteContinueOptions) error {
	panic("unexpected Continue call")
}
func (s *stubRoute) Fallback(...playwright.RouteFallbackOptions) error {
	panic("unexpected Fallback call")
}
func (s *stubRoute) Fetch(...playwright.RouteFetchOptions) (playwright.APIResponse, error) {
	panic("unexpected Fetch call")
}
func (s *stubRoute) Abort(errorCodes ...string) error {
	code := "failed"
	if len(errorCodes) > 1 {
		panic("unexpected multiple abort error codes")
	}
	if len(errorCodes) == 1 {
		code = errorCodes[0]
	}
	if !playwrightAbortCodes[code] {
		panic("invalid playwright abort error code: " + code)
	}
	s.aborted = true
	s.abortCode = code
	return nil
}
func (s *stubRoute) Fulfill(options ...playwright.RouteFulfillOptions) error {
	s.fulfilled = true
	if len(options) == 1 {
		option := options[0]
		if option.Status != nil {
			s.fulfilledCode = *option.Status
		}
		if option.ContentType != nil {
			s.fulfilledType = *option.ContentType
			s.contentTypeSet = true
		}
		s.fulfilledHeaders = option.Headers
		s.fulfilledBody, _ = option.Body.([]byte)
	}
	return nil
}

var _ playwright.Route = (*stubRoute)(nil)

// testContext builds a render context carrying the budget and page
// host the handler reads.
func testContext(t *testing.T, pageHost string) (context.Context, *requestBudget) {
	t.Helper()
	budget := &requestBudget{limit: 10}
	ctx := context.WithValue(context.Background(), budgetKey, budget)
	ctx = context.WithValue(ctx, pageHostKey, pageHost)
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("cookiejar.New: %v", err)
	}
	ctx = context.WithValue(ctx, cookieJarKey, jar)
	return ctx, budget
}

// TestServiceRequestRecordsCrossHostRedirect pins the capture
// contract: a serviced request whose fetch carries the cross-host
// sentinel records the destination in the budget, and the route is
// aborted - never fulfilled with a redirect response.
func TestServiceRequestRecordsCrossHostRedirect(t *testing.T) {
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(other.Close)

	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL, http.StatusFound)
	}))
	t.Cleanup(origin.Close)

	parsed, err := url.Parse(other.URL)
	if err != nil {
		t.Fatal(err)
	}
	client := fetch.New(fetch.Config{
		UserAgent: "sever-test", Timeout: 5 * time.Second,
		MaxBodyBytes: 1 << 20, MaxRedirectHops: 5,
	})
	engine := &Engine{client: client, bodyCap: 1 << 20, throttle: NewThrottle(1000, 10, 0)}

	ctx, budget := testContext(t, pageHost(origin.URL))
	route := &stubRoute{url: origin.URL + "/"}
	engine.serviceRequest(ctx, route)

	if !route.aborted {
		t.Fatal("cross-host redirect must abort the route")
	}
	if route.fulfilled {
		t.Fatal("cross-host redirect must never be fulfilled")
	}
	if got := budget.redirectedTo(); got != parsed.Host {
		t.Fatalf("recorded redirect %q, want %q", got, parsed.Host)
	}
}

// TestServiceRequestAbortsOffHostRequests pins the same-host gate:
// a request to another host aborts before any fetch, spends no
// budget, and records no redirect (the gate is not a redirect).
func TestServiceRequestAbortsOffHostRequests(t *testing.T) {
	client := fetch.New(fetch.Config{
		UserAgent: "sever-test", Timeout: 5 * time.Second,
		MaxBodyBytes: 1 << 20, MaxRedirectHops: 5,
	})
	engine := &Engine{client: client, bodyCap: 1 << 20, throttle: NewThrottle(1000, 10, 0)}

	ctx, budget := testContext(t, "example.com:443")
	route := &stubRoute{url: "https://evil.example.net/pixel.gif"}
	engine.serviceRequest(ctx, route)

	if !route.aborted {
		t.Fatal("off-host request must abort")
	}
	if budget.servicedCount() != 0 {
		t.Fatalf("off-host request must not spend the budget, spent %d", budget.servicedCount())
	}
	if got := budget.redirectedTo(); got != "" {
		t.Fatalf("off-host abort must not record a redirect, got %q", got)
	}
}

func TestServiceRequestFulfillsSameHostAndRecordsNavigation(t *testing.T) {
	body := []byte(`<html><body>rendered</body></html>`)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("X-Test", "value")
		w.Header().Set("Content-Security-Policy", "default-src 'self'")
		w.Header().Add("Set-Cookie", "a=1")
		w.Header().Add("Set-Cookie", "b=2")
		_, _ = w.Write(body)
	}))
	t.Cleanup(server.Close)

	client := fetch.New(fetch.Config{
		UserAgent: "sever-test", Timeout: 5 * time.Second,
		MaxBodyBytes: 1 << 20, MaxRedirectHops: 5,
	})
	engine := &Engine{client: client, bodyCap: 1 << 20, throttle: NewThrottle(1000, 10, 0)}

	ctx, budget := testContext(t, pageHost(server.URL))
	route := &stubRoute{url: server.URL + "/", navigation: true}
	engine.serviceRequest(ctx, route)

	if route.aborted || !route.fulfilled {
		t.Fatalf("same-host GET must fulfill: aborted=%v fulfilled=%v",
			route.aborted, route.fulfilled)
	}
	if route.fulfilledCode != http.StatusOK {
		t.Fatalf("fulfilled status %d, want 200", route.fulfilledCode)
	}
	if string(route.fulfilledBody) != string(body) {
		t.Fatalf("fulfilled body %q, want %q", route.fulfilledBody, body)
	}
	if !route.contentTypeSet || route.fulfilledType != "text/html; charset=utf-8" {
		t.Fatalf("fulfilled content type %q (set=%v)", route.fulfilledType, route.contentTypeSet)
	}
	if route.fulfilledHeaders["x-test"] != "value" {
		t.Fatalf("custom response header lost: %v", route.fulfilledHeaders)
	}
	if route.fulfilledHeaders["content-security-policy"] != "default-src 'self'" {
		t.Fatalf("CSP header lost: %v", route.fulfilledHeaders)
	}
	if route.fulfilledHeaders["set-cookie"] != "a=1\nb=2" {
		t.Fatalf("set-cookie header wrong: %q", route.fulfilledHeaders["set-cookie"])
	}
	nav := budget.navigation()
	if nav == nil || nav.StatusCode != http.StatusOK {
		t.Fatalf("navigation not recorded: %+v", nav)
	}
}

// TestServiceRequestReplaysSameHostCookie pins the cookie bridge: the
// browser's Cookie header is replayed on the same-host fetch so
// cookie-gated hydration sees the session the browser holds.
func TestServiceRequestReplaysSameHostCookie(t *testing.T) {
	var gotCookie string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotCookie = r.Header.Get("Cookie")
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html><body>ok</body></html>`))
	}))
	t.Cleanup(server.Close)
	client := fetch.New(fetch.Config{
		UserAgent: "sever-test", Timeout: 5 * time.Second,
		MaxBodyBytes: 1 << 20, MaxRedirectHops: 5,
	})
	engine := &Engine{client: client, bodyCap: 1 << 20, throttle: NewThrottle(1000, 10, 0)}
	ctx, _ := testContext(t, pageHost(server.URL))
	route := &stubRoute{
		url: server.URL + "/", navigation: true,
		headers: map[string]string{"cookie": "session=abc"},
	}
	engine.serviceRequest(ctx, route)
	if !route.fulfilled {
		t.Fatal("same-host GET with cookie must fulfill")
	}
	if gotCookie != "session=abc" {
		t.Fatalf("cookie header = %q, want session=abc", gotCookie)
	}
}

// TestFulfillOptionsSkipsEmptyContentTypeAndHopHeaders pins the
// fulfill option rules: no empty content-type header reaches the
// browser, hop-by-hop and length headers are never forwarded, and a
// missing content type stays unset.
func TestFulfillOptionsSkipsEmptyContentTypeAndHopHeaders(t *testing.T) {
	result := fetch.Result{
		StatusCode: http.StatusOK,
		Body:       []byte("body"),
		Headers: http.Header{
			"X-Test":            {"value"},
			"Content-Length":    {"999"},
			"Connection":        {"keep-alive"},
			"Keep-Alive":        {"timeout=5"},
			"Proxy-Connection":  {"keep-alive"},
			"Transfer-Encoding": {"chunked"},
			"Upgrade":           {"h2c"},
			"Set-Cookie":        {"a=1", "b=2"},
		},
	}
	options := fulfillOptions(result)
	if options.ContentType != nil {
		t.Fatalf("empty content type must stay nil, got %q", *options.ContentType)
	}
	if options.Headers["x-test"] != "value" {
		t.Fatalf("custom header missing: %v", options.Headers)
	}
	if options.Headers["set-cookie"] != "a=1\nb=2" {
		t.Fatalf("set-cookie join wrong: %q", options.Headers["set-cookie"])
	}
	for _, skipped := range []string{
		"content-length", "connection", "keep-alive",
		"proxy-connection", "transfer-encoding", "upgrade",
	} {
		if _, ok := options.Headers[skipped]; ok {
			t.Fatalf("header %q must not be forwarded: %v", skipped, options.Headers)
		}
	}
}

// TestServiceRequestRecordsOnlyNavigationRequest pins the navigation
// seam: a subresource serviced before the navigation request never
// becomes the recorded navigation response.
func TestServiceRequestRecordsOnlyNavigationRequest(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/asset.js" {
			w.Header().Set("Content-Type", "application/javascript")
			_, _ = w.Write([]byte(`console.log("asset")`))
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(`<html><body>page</body></html>`))
	}))
	t.Cleanup(server.Close)

	client := fetch.New(fetch.Config{
		UserAgent: "sever-test", Timeout: 5 * time.Second,
		MaxBodyBytes: 1 << 20, MaxRedirectHops: 5,
	})
	engine := &Engine{client: client, bodyCap: 1 << 20, throttle: NewThrottle(1000, 10, 0)}
	ctx, budget := testContext(t, pageHost(server.URL))

	asset := &stubRoute{url: server.URL + "/asset.js"}
	engine.serviceRequest(ctx, asset)
	if !asset.fulfilled {
		t.Fatal("subresource must fulfill")
	}
	if nav := budget.navigation(); nav != nil {
		t.Fatalf("subresource recorded as navigation: %+v", nav)
	}

	pageRoute := &stubRoute{url: server.URL + "/", navigation: true}
	engine.serviceRequest(ctx, pageRoute)
	nav := budget.navigation()
	if nav == nil || nav.StatusCode != http.StatusOK ||
		!strings.Contains(nav.ContentType, "text/html") {
		t.Fatalf("navigation request not recorded: %+v", nav)
	}
}

// TestServiceRequestFollowsSameHostRedirectRecordsFinalURL pins the
// redirect evidence: the fetch client follows a same-host redirect to
// the terminal hop and the navigation record carries the final URL the
// renderer re-navigates to.
func TestServiceRequestFollowsSameHostRedirectRecordsFinalURL(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/start" {
			http.Redirect(w, r, "/final", http.StatusFound)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(`<html><body>final</body></html>`))
	}))
	t.Cleanup(server.Close)

	client := fetch.New(fetch.Config{
		UserAgent: "sever-test", Timeout: 5 * time.Second,
		MaxBodyBytes: 1 << 20, MaxRedirectHops: 5,
	})
	engine := &Engine{client: client, bodyCap: 1 << 20, throttle: NewThrottle(1000, 10, 0)}
	ctx, budget := testContext(t, pageHost(server.URL))
	route := &stubRoute{url: server.URL + "/start", navigation: true}
	engine.serviceRequest(ctx, route)

	if !route.fulfilled || route.fulfilledCode != http.StatusOK {
		t.Fatalf("redirected navigation must fulfill the terminal response: %+v", route)
	}
	nav := budget.navigation()
	if nav == nil || nav.FinalURL != server.URL+"/final" {
		t.Fatalf("navigation final URL = %+v, want %s/final", nav, server.URL)
	}
	if nav.Body == nil || !strings.Contains(string(nav.Body), "final") {
		t.Fatalf("navigation raw body lost: %q", nav.Body)
	}
}

// TestServiceRequestKeepsRedirectCookies pins the redirect cookie bridge:
// a Set-Cookie on a same-host redirect is applied to the terminal request
// instead of being dropped with the intermediate response.
func TestServiceRequestKeepsRedirectCookies(t *testing.T) {
	var finalCookie string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/start" {
			http.SetCookie(w, &http.Cookie{
				Name: "session", Value: "abc", Path: "/",
				HttpOnly: true, Secure: true,
			})
			http.Redirect(w, r, "/final", http.StatusFound)
			return
		}
		finalCookie = r.Header.Get("Cookie")
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html><body>final</body></html>`))
	}))
	t.Cleanup(server.Close)

	client := fetch.New(fetch.Config{
		UserAgent: "sever-test", Timeout: 5 * time.Second,
		MaxBodyBytes: 1 << 20, MaxRedirectHops: 5,
	})
	engine := &Engine{client: client, bodyCap: 1 << 20, throttle: NewThrottle(1000, 10, 0)}
	ctx, budget := testContext(t, pageHost(server.URL))
	route := &stubRoute{url: server.URL + "/start", navigation: true}

	engine.serviceRequest(ctx, route)

	if !route.fulfilled || route.fulfilledCode != http.StatusOK {
		t.Fatalf("redirected navigation must fulfill the terminal response: %+v", route)
	}
	if finalCookie != "session=abc" {
		t.Fatalf("terminal request cookie = %q, want session=abc", finalCookie)
	}
	nav := budget.navigation()
	if nav == nil || nav.FinalURL != server.URL+"/final" {
		t.Fatalf("navigation final URL = %+v, want %s/final", nav, server.URL)
	}
	if len(nav.Cookies) != 1 || nav.Cookies[0].Name != "session" ||
		!nav.Cookies[0].HttpOnly || !nav.Cookies[0].Secure {
		t.Fatalf("navigation cookies = %+v, want session with flags", nav.Cookies)
	}
}

// TestServiceRequestAbortsWithoutBudget pins the fail-closed handler:
// a render context without a request budget aborts the route before
// any fetch or fulfillment.
func TestServiceRequestAbortsWithoutBudget(t *testing.T) {
	client := fetch.New(fetch.Config{
		UserAgent: "sever-test", Timeout: 5 * time.Second,
		MaxBodyBytes: 1 << 20, MaxRedirectHops: 5,
	})
	engine := &Engine{client: client, bodyCap: 1 << 20, throttle: NewThrottle(1000, 10, 0)}
	ctx := context.WithValue(context.Background(), pageHostKey, "example.com:443")
	route := &stubRoute{url: "https://example.com/"}
	engine.serviceRequest(ctx, route)
	if !route.aborted || route.fulfilled {
		t.Fatalf("missing budget must abort: aborted=%v fulfilled=%v",
			route.aborted, route.fulfilled)
	}
}

// TestServiceRequestAbortsNonGET pins the GET-only law: a page POST
// never reaches the fetch client and never spends the request budget.
func TestServiceRequestAbortsNonGET(t *testing.T) {
	client := fetch.New(fetch.Config{
		UserAgent: "sever-test", Timeout: 5 * time.Second,
		MaxBodyBytes: 1 << 20, MaxRedirectHops: 5,
	})
	engine := &Engine{client: client, bodyCap: 1 << 20, throttle: NewThrottle(1000, 10, 0)}

	ctx, budget := testContext(t, "example.com:443")
	route := &stubRoute{url: "https://example.com/api", method: http.MethodPost}
	engine.serviceRequest(ctx, route)

	if !route.aborted || route.fulfilled {
		t.Fatalf("POST must abort, never fulfill: aborted=%v fulfilled=%v",
			route.aborted, route.fulfilled)
	}
	if budget.servicedCount() != 0 {
		t.Fatalf("aborted POST must not spend the budget, spent %d", budget.servicedCount())
	}
}

func TestServiceRequestAbortsOverBudget(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html></html>`))
	}))
	t.Cleanup(server.Close)

	client := fetch.New(fetch.Config{
		UserAgent: "sever-test", Timeout: 5 * time.Second,
		MaxBodyBytes: 1 << 20, MaxRedirectHops: 5,
	})
	engine := &Engine{client: client, bodyCap: 1 << 20, throttle: NewThrottle(1000, 10, 0)}
	ctx := context.WithValue(context.Background(), pageHostKey, pageHost(server.URL))
	budget := &requestBudget{limit: 1}
	ctx = context.WithValue(ctx, budgetKey, budget)

	first := &stubRoute{url: server.URL + "/"}
	engine.serviceRequest(ctx, first)
	if !first.fulfilled {
		t.Fatal("first request must fulfill under the budget")
	}
	second := &stubRoute{url: server.URL + "/asset.js"}
	engine.serviceRequest(ctx, second)
	if !second.aborted || second.fulfilled {
		t.Fatalf("over-budget request must abort: aborted=%v fulfilled=%v",
			second.aborted, second.fulfilled)
	}
	if second.abortCode != "blockedbyclient" {
		t.Fatalf("over-budget abort code %q, want blockedbyclient", second.abortCode)
	}
	if budget.servicedCount() != 1 {
		t.Fatalf("serviced %d, want 1", budget.servicedCount())
	}
}

// TestRequestBudgetRedirectRecordedOnce pins the first-wins rule on
// the redirect record: a second cross-host hop never overwrites the
// first destination.
func TestRequestBudgetRedirectRecordedOnce(t *testing.T) {
	budget := &requestBudget{}
	budget.recordRedirect("evil.example.com")
	budget.recordRedirect("other.example.net")
	if got := budget.redirectedTo(); got != "evil.example.com" {
		t.Fatalf("redirect target %q, want the first record", got)
	}
}
