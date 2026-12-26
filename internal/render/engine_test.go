package render

import (
	"context"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mxschmitt/playwright-go"

	"github.com/forria64/sever/internal/config"
)

// TestNewWithoutDriverFailsWithInstallHint pins the skip-loudly
// contract: an empty driver directory makes New fail before any
// browser launch, and the error names the playwright driver so the
// stage's skip note is actionable.
func TestNewWithoutDriverFailsWithInstallHint(t *testing.T) {
	// Keep the probe hermetic: an externally configured CLI or driver
	// path must not turn this negative test into a real launch.
	t.Setenv("PLAYWRIGHT_CLI_PATH", "")
	t.Setenv("PLAYWRIGHT_DRIVER_PATH", "")
	engine, err := New(config.RenderConfig{
		DriverPath:           t.TempDir(),
		TimeoutSeconds:       5,
		MaxConcurrent:        1,
		MaxRequestsPerRender: 10,
	}, nil, "sever-test", 1<<20, 100, 10, 0)
	if err == nil {
		_ = engine.Close()
		t.Fatal("missing driver must fail New")
	}
	if !strings.Contains(err.Error(), "playwright driver") ||
		!strings.Contains(err.Error(), "install") {
		t.Fatalf("error must name the playwright driver and install hint: %v", err)
	}
}

func TestRenderReturnsCanceledContext(t *testing.T) {
	engine := &Engine{slots: make(chan struct{}, 1)}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	result, err := engine.Render(ctx, "https://example.com/")
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Render canceled error = %v, want context.Canceled", err)
	}
	if result.URL != "https://example.com/" {
		t.Fatalf("result URL %q, want the raw URL", result.URL)
	}
}

// TestRenderResultCarriesNavigationAndRedirect pins the result assembly
// used by every post-navigation exit: the navigation response and the
// captured cross-host redirect target survive a failed navigation.
func TestRenderResultCarriesNavigationAndRedirect(t *testing.T) {
	budget := &requestBudget{limit: 1}
	budget.claim()
	if budget.claim() {
		t.Fatal("claim past the cap must fail")
	}
	budget.recordNavigation(navigationResponse{
		FinalURL:    "https://example.com/final",
		StatusCode:  200,
		ContentType: "text/html",
		Headers:     map[string][]string{"Content-Type": {"text/html"}},
		Body:        []byte("<html>raw</html>"),
		Truncated:   true,
	}, budget.navigationGeneration())
	budget.recordRedirect("other.example.org:443")

	result := renderResult("https://example.com/", budget, nil)
	if result.RedirectedTo != "other.example.org:443" {
		t.Fatalf("redirect target %q lost", result.RedirectedTo)
	}
	if result.StatusCode != 200 || result.FinalURL != "https://example.com/final" {
		t.Fatalf("navigation fields lost: %+v", result)
	}
	if result.ContentType != "text/html" || !result.Truncated {
		t.Fatalf("navigation metadata lost: %+v", result)
	}
	if string(result.NavigationBody) != "<html>raw</html>" {
		t.Fatalf("navigation body lost: %q", result.NavigationBody)
	}
	if result.Requests != 1 {
		t.Fatalf("serviced requests %d, want 1", result.Requests)
	}
	if !result.RequestBudgetExhausted {
		t.Fatal("request cap trip must surface on the render result")
	}
}

type cookieAdderRecorder struct {
	cookies []playwright.OptionalCookie
}

func (r *cookieAdderRecorder) AddCookies(cookies []playwright.OptionalCookie) error {
	r.cookies = append(r.cookies, cookies...)
	return nil
}

// TestSyncResponseCookiesForwardsBrowserContext pins the redirect cookie
// handoff: cookies captured from response Set-Cookie headers reach the
// browser context with their domain, path, security, SameSite, and
// expiry attributes intact.
func TestSyncResponseCookiesForwardsBrowserContext(t *testing.T) {
	expires := time.Unix(1798765432, 0)
	cookies := []*http.Cookie{{
		Name: "session", Value: "abc", Domain: "example.com", Path: "/",
		HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode,
		Expires: expires,
	}}
	recorder := &cookieAdderRecorder{}
	if err := syncResponseCookies(recorder, cookies, "https://example.com/start"); err != nil {
		t.Fatalf("syncResponseCookies: %v", err)
	}
	if len(recorder.cookies) != 1 {
		t.Fatalf("forwarded cookies = %+v, want one", recorder.cookies)
	}
	cookie := recorder.cookies[0]
	if cookie.Name != "session" || cookie.Value != "abc" {
		t.Fatalf("forwarded cookie wrong: %+v", cookie)
	}
	if cookie.Domain == nil || *cookie.Domain != "example.com" {
		t.Fatalf("cookie domain = %v, want example.com", cookie.Domain)
	}
	if cookie.Path == nil || *cookie.Path != "/" {
		t.Fatalf("cookie path = %v, want /", cookie.Path)
	}
	if cookie.HttpOnly == nil || !*cookie.HttpOnly || cookie.Secure == nil || !*cookie.Secure {
		t.Fatalf("cookie security attributes lost: %+v", cookie)
	}
	if cookie.SameSite == nil || *cookie.SameSite != *playwright.SameSiteAttributeLax {
		t.Fatalf("cookie SameSite = %v, want Lax", cookie.SameSite)
	}
	if cookie.Expires == nil || *cookie.Expires != float64(expires.Unix()) {
		t.Fatalf("cookie expires = %v, want %d", cookie.Expires, expires.Unix())
	}
}

func TestSyncResponseCookiesExpiresDeletionCookie(t *testing.T) {
	recorder := &cookieAdderRecorder{}
	now := time.Now().Unix()
	if err := syncResponseCookies(recorder, []*http.Cookie{{
		Name: "session", MaxAge: -1,
	}}, "https://example.com/start"); err != nil {
		t.Fatalf("syncResponseCookies: %v", err)
	}
	if len(recorder.cookies) != 1 {
		t.Fatalf("forwarded cookies = %+v, want one", recorder.cookies)
	}
	cookie := recorder.cookies[0]
	if cookie.Expires == nil || *cookie.Expires >= float64(now) {
		t.Fatalf("deletion cookie must expire in the past, got %v", cookie.Expires)
	}
}

func TestRenderOutcomePropagatesParentCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	result, err := renderOutcome(ctx, Result{URL: "https://example.com/"})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("renderOutcome error = %v, want context.Canceled", err)
	}
	if result.URL != "https://example.com/" {
		t.Fatalf("renderOutcome dropped partial result: %+v", result)
	}
	if _, err := renderOutcome(context.Background(), Result{URL: "https://example.com/"}); err != nil {
		t.Fatalf("live context must stay a miss: %v", err)
	}
}

// TestEgressGuardScriptRemovesDirectEgressAPIs pins the non-HTTP egress
// guard: the init script must remove every channel route interception
// cannot see, and the rewrite body must stay intact.
func TestEgressGuardScriptRemovesDirectEgressAPIs(t *testing.T) {
	const want = `
(() => {
  const blocked = ["RTCPeerConnection", "webkitRTCPeerConnection",
    "RTCDataChannel", "WebTransport"];
  for (const name of blocked) {
    try {
      Object.defineProperty(window, name, {
        value: undefined,
        configurable: false,
        writable: false,
      });
    } catch (_) {
      try { delete window[name]; } catch (_) {}
    }
  }
})();
`
	if egressGuardScript != want {
		t.Fatalf("egress guard script mismatch: %q", egressGuardScript)
	}
}

// initScriptRecorder captures the init script registration without a
// browser.
type initScriptRecorder struct {
	script playwright.Script
	err    error
}

func (r *initScriptRecorder) AddInitScript(script playwright.Script) error {
	r.script = script
	return r.err
}

// TestAttachEgressGuardsRegistersScript pins the wiring: the guard
// script is registered on the context before any page runs.
func TestAttachEgressGuardsRegistersScript(t *testing.T) {
	recorder := &initScriptRecorder{}
	if err := attachEgressGuards(recorder); err != nil {
		t.Fatalf("attachEgressGuards: %v", err)
	}
	if recorder.script.Content == nil || *recorder.script.Content != egressGuardScript {
		t.Fatalf("registered script mismatch: %+v", recorder.script)
	}
	failing := &initScriptRecorder{err: errors.New("register failed")}
	if err := attachEgressGuards(failing); err == nil ||
		!strings.Contains(err.Error(), "egress guard") {
		t.Fatalf("registration failure not wrapped: %v", err)
	}
}

// TestBrowserLaunchArgsDisableBackgroundNetworking pins the launch
// hardening: background networking and non-proxied WebRTC UDP stay off.
func TestBrowserLaunchArgsDisableBackgroundNetworking(t *testing.T) {
	want := []string{
		"--disable-background-networking",
		"--disable-component-update",
		"--disable-domain-reliability",
		"--no-pings",
		"--disable-features=WebTransport",
		"--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
	}
	if !slices.Equal(browserLaunchArgs, want) {
		t.Fatalf("launch args = %v, want %v", browserLaunchArgs, want)
	}
}

// TestRunOptionsKeepsStdoutDiscardedAndRoutesStderr pins the driver
// IO contract: stdout never leaks into the MCP stream, stderr goes to
// the captured sink.
func TestRunOptionsKeepsStdoutDiscardedAndRoutesStderr(t *testing.T) {
	stderr := newTailBuffer(64)
	opts := runOptions(config.RenderConfig{DriverPath: "/tmp/driver"}, stderr)
	if opts.Stdout != io.Discard {
		t.Fatalf("driver stdout must stay discarded, got %v", opts.Stdout)
	}
	if opts.Stderr != stderr {
		t.Fatalf("driver stderr must go to the tail buffer, got %v", opts.Stderr)
	}
	if opts.DriverDirectory != "/tmp/driver" {
		t.Fatalf("driver directory %q, want /tmp/driver", opts.DriverDirectory)
	}
}

// TestTailBufferKeepsLastBytes pins the bounded tail: old bytes drop
// and the suffix survives for the startup error.
func TestTailBufferKeepsLastBytes(t *testing.T) {
	buf := newTailBuffer(4)
	if _, err := buf.Write([]byte("abcdef")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if got := buf.String(); got != "cdef" {
		t.Fatalf("tail %q, want cdef", got)
	}
	if suffix := driverStderrSuffix(buf); suffix != ": driver stderr: cdef" {
		t.Fatalf("suffix %q", suffix)
	}
	empty := newTailBuffer(4)
	if suffix := driverStderrSuffix(empty); suffix != "" {
		t.Fatalf("empty tail suffix %q", suffix)
	}
}

// TestAcquireSlotHonorsCancellation pins the post-acquire context
// re-check: a canceled context never leaks a render slot.
func TestAcquireSlotHonorsCancellation(t *testing.T) {
	engine := &Engine{slots: make(chan struct{}, 1)}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for i := 0; i < 100; i++ {
		if err := engine.acquireSlot(ctx); !errors.Is(err, context.Canceled) {
			t.Fatalf("acquireSlot canceled error = %v, want context.Canceled", err)
		}
		if len(engine.slots) != 0 {
			t.Fatal("canceled acquireSlot leaked a render slot")
		}
	}
}

// TestWatchContextDoneClosesOnCancel pins the render cancellation
// watcher: cancel runs the closer and a normal stop leaves it idle.
func TestWatchContextDoneClosesOnCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	closed := make(chan struct{}, 1)
	stop := watchContextDone(ctx, func() error {
		closed <- struct{}{}
		return nil
	})
	cancel()
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("watcher did not run the closer on cancel")
	}
	stop()

	idle := make(chan struct{}, 1)
	stopIdle := watchContextDone(context.Background(), func() error {
		idle <- struct{}{}
		return nil
	})
	stopIdle()
	if len(idle) != 0 {
		t.Fatal("stopped watcher must not run the closer")
	}
}

// TestNavigationOptionsWaitForLoad pins the Goto wait state: load
// returns once the document and its resources are in, and the
// best-effort networkidle settle runs afterward so polling pages still
// reach the DOM harvest.
func TestNavigationOptionsWaitForLoad(t *testing.T) {
	options := navigationOptions(context.Background(), 30*time.Second)
	if options.WaitUntil == nil || *options.WaitUntil != *playwright.WaitUntilStateLoad {
		t.Fatalf("Goto wait state = %v, want load", options.WaitUntil)
	}
	if options.Timeout == nil || *options.Timeout <= 0 {
		t.Fatalf("Goto timeout missing: %v", options.Timeout)
	}
}

// TestNavigationTimeoutReservesBeforeRenderDeadline pins the timeout
// ordering: navigation always expires before the render context
// closes, so a slow page reports a navigation timeout instead of a
// closed browser context.
func TestNavigationTimeoutReservesBeforeRenderDeadline(t *testing.T) {
	tests := []struct {
		name      string
		remaining time.Duration
		want      time.Duration
	}{
		{"full render budget with reserve", 32 * time.Second, 30 * time.Second},
		{"full budget", 30 * time.Second, 28 * time.Second},
		{"mid budget", 8 * time.Second, 6 * time.Second},
		{"short budget", 4 * time.Second, 3 * time.Second},
		{"very short", time.Second, 750 * time.Millisecond},
		{"expired", 0, time.Millisecond},
		{"negative", -time.Second, time.Millisecond},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := navigationTimeoutFor(test.remaining); got != test.want {
				t.Fatalf("navigationTimeoutFor(%v) = %v, want %v",
					test.remaining, got, test.want)
			}
		})
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if got := navigationTimeout(ctx, time.Minute); got <= 27*time.Second || got >= 30*time.Second {
		t.Fatalf("navigationTimeout from context deadline = %v, want a reserved slice under 30s", got)
	}
}

// TestRenavigationTargetOnlySameHostRedirect pins the re-navigation
// decision: only a same-host redirect to a different URL triggers the
// second navigation.
func TestRenavigationTargetOnlySameHostRedirect(t *testing.T) {
	tests := []struct {
		name   string
		rawURL string
		nav    *navigationResponse
		want   string
	}{
		{
			name: "same host redirect", rawURL: "https://example.com/a",
			nav:  &navigationResponse{FinalURL: "https://example.com/b"},
			want: "https://example.com/b",
		},
		{
			name: "same url", rawURL: "https://example.com/a",
			nav:  &navigationResponse{FinalURL: "https://example.com/a"},
			want: "",
		},
		{
			name: "cross host", rawURL: "https://example.com/a",
			nav:  &navigationResponse{FinalURL: "https://other.example.org/b"},
			want: "",
		},
		{name: "nil navigation", rawURL: "https://example.com/a", nav: nil, want: ""},
		{
			name: "empty final url", rawURL: "https://example.com/a",
			nav: &navigationResponse{}, want: "",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := renavigationTarget(test.rawURL, test.nav); got != test.want {
				t.Fatalf("renavigationTarget = %q, want %q", got, test.want)
			}
		})
	}
}
