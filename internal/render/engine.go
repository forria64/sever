// Package render owns the optional headless render lane: crawled pages
// are re-rendered in a locally installed browser through playwright-go
// so SPA pages that build navigation client-side enter the harvest.
// The lane is config-gated and skips loudly when the playwright driver
// or the browser binary is missing.
//
// The fetch law holds inside this package: the browser never issues a
// direct network request. Every HTTP request a page makes is
// intercepted at the BrowserContext level and serviced through the
// shared fetch.Client; page-opened WebSocket connections are closed on
// open because Playwright's HTTP route interception never sees them;
// service worker registration is blocked on the render context for the
// same reason; WebRTC and WebTransport are removed from the page
// environment by an init script, and the browser launches with
// background networking disabled. Redirect responses are never handed
// to the browser: Playwright follows a fulfilled redirect natively
// without re-entering the route handler, so the browser would escape
// the bridge on the second hop - same-host chains are followed inside
// fetch.Client, the terminal response is fulfilled, and the renderer
// re-navigates once to the terminal URL so the document base matches
// the final response.
package render

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/mxschmitt/playwright-go"

	"github.com/forria64/sever/internal/config"
	"github.com/forria64/sever/internal/fetch"
)

// egressGuardScript runs before page scripts in every frame and removes
// the non-HTTP egress channels Playwright's route interception cannot
// see: WebRTC and WebTransport.
const egressGuardScript = `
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

// browserLaunchArgs disables Chromium's background networking and
// non-proxied WebRTC UDP so the browser process itself never reaches
// the network outside the intercepted page requests.
var browserLaunchArgs = []string{
	"--disable-background-networking",
	"--disable-component-update",
	"--disable-domain-reliability",
	"--no-pings",
	"--disable-features=WebTransport",
	"--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
}

// driverStderrTailBytes bounds the driver stderr tail attached to
// startup errors.
const driverStderrTailBytes = 4096

// renderContentReserve is the slice of the render deadline kept back
// from navigation so Playwright reports its own timeout before the
// cancellation watcher closes the context, and DOM serialization has
// time to finish after a slow navigation settles.
const renderContentReserve = 2 * time.Second

// Renderer is the contract the crawler consumes: render one URL and
// return the navigation metadata plus the serialized DOM.
type Renderer interface {
	Render(ctx context.Context, url string) (Result, error)
}

// Result is the rendered navigation outcome. StatusCode, ContentType,
// Headers, and FinalURL come from the navigation request's fetch
// result, so the caller can run the same response classification the
// static crawl uses.
type Result struct {
	URL         string
	FinalURL    string
	StatusCode  int
	ContentType string
	Headers     map[string][]string
	Body        []byte
	// NavigationBody is the raw navigation response body, kept so
	// response classification such as wall markers does not have to
	// inspect the serialized DOM.
	NavigationBody []byte
	// Requests counts the interception-serviced fetches of the render.
	Requests int
	// Truncated marks a navigation body over the render cap: the DOM
	// is incomplete and the result must not feed the harvest.
	Truncated bool
	// RequestBudgetExhausted marks a render whose request cap tripped:
	// later subresources were aborted and the DOM may be incomplete.
	RequestBudgetExhausted bool
	// NavigationError carries the browser navigation or DOM
	// serialization failure when the render produced no usable DOM;
	// empty on success.
	NavigationError string
	// RedirectedTo carries the destination of the first cross-host
	// redirect aborted during the render: a same-host fetch answered
	// with a redirect to another host. Off-host requests, including
	// direct JS navigations, abort at the same-host gate without
	// recording a destination. Empty when no cross-host redirect
	// occurred.
	RedirectedTo string
}

// Engine is one playwright instance plus one browser process, scoped
// to a single run. Renders are serialized by a browser-wide semaphore
// (config max_concurrent) and each render runs in a fresh
// BrowserContext so target cookies and storage never persist across
// hosts.
type Engine struct {
	pw          *playwright.Playwright
	browser     playwright.Browser
	client      *fetch.Client
	userAgent   string
	bodyCap     int64
	throttle    *Throttle
	slots       chan struct{}
	timeout     time.Duration
	maxRequests int
}

// New starts the playwright driver and launches the browser. The
// driver path override only lands when configured; otherwise the
// library's PLAYWRIGHT_DRIVER_PATH env and default cache directory
// apply. An explicit browser_path pins the executable; empty launches
// the registry browser the driver install downloaded. Chromium's
// sandbox is enabled explicitly because Playwright disables it by
// default, and RunOptions pins Stdout to Discard so driver chatter can
// never reach sever's stdout; driver stderr is captured into a
// bounded tail attached to startup errors.
func New(
	cfg config.RenderConfig, client *fetch.Client, userAgent string, bodyCap int64,
	ratePerSecond float64, burst int, jitter float64,
) (*Engine, error) {
	stderr := newTailBuffer(driverStderrTailBytes)
	pw, err := playwright.Run(runOptions(cfg, stderr))
	if err != nil {
		return nil, fmt.Errorf(
			"starting playwright driver (install once with the playwright CLI; sever never downloads it): %w%s",
			err, driverStderrSuffix(stderr))
	}

	launchOpts := playwright.BrowserTypeLaunchOptions{
		Headless:        playwright.Bool(true),
		ChromiumSandbox: playwright.Bool(true),
		Args:            append([]string(nil), browserLaunchArgs...),
	}
	if cfg.BrowserPath != "" {
		// An explicit path pins the executable; empty means playwright's
		// own registry browser - the Chrome for Testing revision the
		// driver install downloaded, version-matched to this driver.
		launchOpts.ExecutablePath = playwright.String(cfg.BrowserPath)
	}
	browser, err := pw.Chromium.Launch(launchOpts)
	if err != nil {
		if stopErr := pw.Stop(); stopErr != nil {
			err = errors.Join(err, fmt.Errorf("stopping playwright driver: %w", stopErr))
		}
		return nil, fmt.Errorf("launching browser: %w%s", err, driverStderrSuffix(stderr))
	}

	maxConcurrent := cfg.MaxConcurrent
	if maxConcurrent <= 0 {
		maxConcurrent = 1
	}
	return &Engine{
		pw:          pw,
		browser:     browser,
		client:      client,
		userAgent:   userAgent,
		bodyCap:     bodyCap,
		throttle:    NewThrottle(ratePerSecond, burst, jitter),
		slots:       make(chan struct{}, maxConcurrent),
		timeout:     time.Duration(cfg.TimeoutSeconds * float64(time.Second)),
		maxRequests: cfg.MaxRequestsPerRender,
	}, nil
}

// Throttle returns the engine's shared per-host throttle so the static
// crawler can pace its fetches against the same bucket.
func (e *Engine) Throttle() *Throttle {
	return e.throttle
}

// Close stops the browser and the playwright driver.
func (e *Engine) Close() error {
	err := e.browser.Close()
	if stopErr := e.pw.Stop(); stopErr != nil {
		err = errors.Join(err, fmt.Errorf("stopping playwright driver: %w", stopErr))
	}
	return err
}

// Render implements Renderer. A fresh BrowserContext isolates the
// render; Goto waits for load and then a best-effort networkidle settle
// gives client-rendered pages time to hydrate before the DOM is
// serialized. Parent cancellation and the per-render timeout close the
// context so navigation and DOM serialization unblock promptly;
// navigation keeps a reserve before that deadline so a timeout reports
// as a navigation timeout.
func (e *Engine) Render(ctx context.Context, rawURL string) (Result, error) {
	if err := ctx.Err(); err != nil {
		return Result{URL: rawURL}, err
	}
	if err := e.acquireSlot(ctx); err != nil {
		return Result{URL: rawURL}, err
	}
	defer func() { <-e.slots }()

	renderCtx, cancel := context.WithTimeout(ctx, e.timeout+renderContentReserve)
	defer cancel()

	budget := &requestBudget{limit: e.maxRequests}
	renderCtx = context.WithValue(renderCtx, budgetKey, budget)
	renderCtx = context.WithValue(renderCtx, pageHostKey, pageHost(rawURL))

	opts := playwright.BrowserNewContextOptions{
		UserAgent:      playwright.String(e.userAgent),
		ServiceWorkers: playwright.ServiceWorkerPolicyBlock,
	}
	browserContext, err := e.browser.NewContext(opts)
	if err != nil {
		return Result{URL: rawURL}, fmt.Errorf("creating render context: %w", err)
	}
	defer func() {
		cancel()
		_ = browserContext.Close()
	}()
	stopWatch := watchContextDone(renderCtx, func() error {
		return browserContext.Close()
	})
	defer stopWatch()

	if err := attachEgressGuards(browserContext); err != nil {
		return Result{URL: rawURL}, err
	}
	if err := e.attachInterception(browserContext, renderCtx); err != nil {
		return Result{URL: rawURL}, fmt.Errorf("attaching interception: %w", err)
	}

	page, err := browserContext.NewPage()
	if err != nil {
		return Result{URL: rawURL, Requests: budget.servicedCount()},
			fmt.Errorf("opening render page: %w", err)
	}

	navigation := navigationOptions(renderCtx, e.timeout)
	if _, err := page.Goto(rawURL, navigation); err != nil {
		// A failed navigation (abort, off-host escape, budget trip) is
		// a render miss, not a lane error: the caller keeps the static
		// row. Redirect, navigation, and failure evidence still ride
		// the result so the run log can name the miss.
		result := renderResult(rawURL, budget, nil)
		result.NavigationError = err.Error()
		return renderOutcome(ctx, result)
	}
	if nav := budget.navigation(); nav != nil {
		if err := syncResponseCookies(browserContext, nav.Cookies, rawURL, nav.FinalURL); err != nil {
			result := renderResult(rawURL, budget, nil)
			result.NavigationError = fmt.Sprintf("syncing render cookies: %v", err)
			return renderOutcome(ctx, result)
		}
	}
	// Same-host redirects were followed inside fetch.Client and the
	// terminal body was fulfilled under the requested URL. Navigate
	// once more to the terminal URL so the browser document base
	// matches the response the harvest will parse.
	if target := renavigationTarget(rawURL, budget.navigation()); target != "" && budget.hasCapacity() {
		budget.resetNavigation()
		if _, err := page.Goto(target, navigationOptions(renderCtx, e.timeout)); err != nil {
			result := renderResult(rawURL, budget, nil)
			result.NavigationError = err.Error()
			return renderOutcome(ctx, result)
		}
		if nav := budget.navigation(); nav != nil {
			if err := syncResponseCookies(browserContext, nav.Cookies, target, nav.FinalURL); err != nil {
				result := renderResult(rawURL, budget, nil)
				result.NavigationError = fmt.Sprintf("syncing render cookies: %v", err)
				return renderOutcome(ctx, result)
			}
		}
	}
	// Best-effort network idle: Playwright discourages networkidle as a
	// hard gate, and polling pages never reach it. Wait up to the
	// remaining budget for hydration, then serialize whatever DOM is
	// present; only a canceled render is a miss.
	settle := playwright.PageWaitForLoadStateOptions{
		State:   playwright.LoadStateNetworkidle,
		Timeout: playwright.Float(navigationTimeout(renderCtx, e.timeout).Seconds() * 1000),
	}
	if err := page.WaitForLoadState(settle); err != nil && renderCtx.Err() != nil {
		result := renderResult(rawURL, budget, nil)
		result.NavigationError = err.Error()
		return renderOutcome(ctx, result)
	}

	content, err := page.Content()
	if err != nil {
		result := renderResult(rawURL, budget, nil)
		result.NavigationError = err.Error()
		return renderOutcome(ctx, result)
	}
	// Script-generated DOM can exceed the configured render body cap;
	// treat an oversized serialized DOM as a truncated render.
	if e.bodyCap > 0 && int64(len(content)) > e.bodyCap {
		result := renderResult(rawURL, budget, nil)
		result.Truncated = true
		return renderOutcome(ctx, result)
	}
	return renderOutcome(ctx, renderResult(rawURL, budget, []byte(content)))
}

// renderOutcome keeps parent cancellation visible to the caller while
// leaving a per-render deadline expiry as a fail-soft render miss.
func renderOutcome(ctx context.Context, result Result) (Result, error) {
	if err := ctx.Err(); err != nil {
		return result, err
	}
	return result, nil
}

// navigationOptions builds the Goto options for the current render
// context. Goto waits for the load event, not networkidle, so a page
// that keeps a polling connection open still reaches the DOM harvest;
// the navigation timeout stays ahead of the render deadline so a slow
// page reports Playwright's timeout instead of a closed context.
func navigationOptions(ctx context.Context, fallback time.Duration) playwright.PageGotoOptions {
	return playwright.PageGotoOptions{
		WaitUntil: playwright.WaitUntilStateLoad,
		Timeout:   playwright.Float(navigationTimeout(ctx, fallback).Seconds() * 1000),
	}
}

// navigationTimeout derives the navigation timeout from the render
// context deadline, falling back to the configured timeout when the
// context carries no deadline.
func navigationTimeout(ctx context.Context, fallback time.Duration) time.Duration {
	remaining := fallback
	if deadline, ok := ctx.Deadline(); ok {
		remaining = time.Until(deadline)
	}
	return navigationTimeoutFor(remaining)
}

// navigationTimeoutFor reserves renderContentReserve (or a quarter of
// a short remaining budget) so the navigation timeout always expires
// before the render context closes the browser context.
func navigationTimeoutFor(remaining time.Duration) time.Duration {
	if remaining <= 0 {
		return time.Millisecond
	}
	reserve := renderContentReserve
	if remaining <= 2*reserve {
		reserve = remaining / 4
	}
	if reserve >= remaining {
		return remaining / 2
	}
	return remaining - reserve
}

// acquireSlot takes one render slot, honoring context cancellation both
// while waiting and after the slot is taken.
func (e *Engine) acquireSlot(ctx context.Context) error {
	select {
	case e.slots <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	if err := ctx.Err(); err != nil {
		<-e.slots
		return err
	}
	return nil
}

// initScriptContext is the narrow seam for the egress guard so tests
// can pin the init-script registration without a browser.
type initScriptContext interface {
	AddInitScript(script playwright.Script) error
}

// attachEgressGuards registers the init script that removes WebRTC and
// WebTransport from every page and frame before site scripts run.
func attachEgressGuards(browserContext initScriptContext) error {
	if err := browserContext.AddInitScript(playwright.Script{
		Content: playwright.String(egressGuardScript),
	}); err != nil {
		return fmt.Errorf("registering egress guard script: %w", err)
	}
	return nil
}

// watchContextDone runs closer when ctx is done and returns a stop
// function that ends the watch and waits for its goroutine.
func watchContextDone(ctx context.Context, closer func() error) func() {
	done := make(chan struct{})
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		select {
		case <-ctx.Done():
			_ = closer()
		case <-done:
		}
	}()
	return func() {
		close(done)
		<-finished
	}
}

// renavigationTarget returns the same-host terminal URL a redirect
// landed on when it differs from the requested URL, empty otherwise.
func renavigationTarget(rawURL string, nav *navigationResponse) string {
	if nav == nil || nav.FinalURL == "" || nav.FinalURL == rawURL {
		return ""
	}
	if !sameHost(nav.FinalURL, pageHost(rawURL)) {
		return ""
	}
	return nav.FinalURL
}

// runOptions builds the driver run options: stdout stays discarded so
// driver chatter can never reach sever's stdout, while stderr goes to
// the caller-supplied sink.
func runOptions(cfg config.RenderConfig, stderr io.Writer) *playwright.RunOptions {
	opts := &playwright.RunOptions{
		Verbose: false,
		Stdout:  io.Discard,
		Stderr:  stderr,
	}
	if cfg.DriverPath != "" {
		opts.DriverDirectory = cfg.DriverPath
	}
	return opts
}

// tailBuffer keeps the last limit bytes written to it so driver
// diagnostics survive without touching stdout or flooding the run log.
// The driver writes from its own goroutine, so the buffer is guarded.
type tailBuffer struct {
	mu    sync.Mutex
	limit int
	data  []byte
}

// newTailBuffer builds a tail buffer capped at limit bytes.
func newTailBuffer(limit int) *tailBuffer {
	if limit <= 0 {
		limit = 1
	}
	return &tailBuffer{limit: limit}
}

// Write appends p and drops the oldest bytes past the cap.
func (b *tailBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.data = append(b.data, p...)
	if len(b.data) > b.limit {
		b.data = b.data[len(b.data)-b.limit:]
	}
	return len(p), nil
}

// String returns the buffered tail, whitespace-trimmed.
func (b *tailBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return strings.TrimSpace(string(b.data))
}

// driverStderrSuffix formats the captured driver stderr tail for an
// error message, empty when the driver wrote nothing.
func driverStderrSuffix(buf *tailBuffer) string {
	tail := buf.String()
	if tail == "" {
		return ""
	}
	return ": driver stderr: " + tail
}

// renderResult assembles the render outcome from the per-render
// budget: the navigation response (when recorded) plus whatever
// redirect target the bridge captured.
func renderResult(rawURL string, budget *requestBudget, body []byte) Result {
	result := Result{
		URL:                    rawURL,
		Body:                   body,
		Requests:               budget.servicedCount(),
		RedirectedTo:           budget.redirectedTo(),
		RequestBudgetExhausted: budget.overBudget(),
	}
	if nav := budget.navigation(); nav != nil {
		result.FinalURL = nav.FinalURL
		result.StatusCode = nav.StatusCode
		result.ContentType = nav.ContentType
		result.Headers = nav.Headers
		result.NavigationBody = nav.Body
		result.Truncated = nav.Truncated
	}
	return result
}

// cookieAdder is the narrow BrowserContext surface cookie sync needs.
type cookieAdder interface {
	AddCookies(cookies []playwright.OptionalCookie) error
}

// syncResponseCookies forwards Set-Cookie values collected from the
// render bridge's response chain to the browser context, preserving the
// cookie attributes the stdlib jar discards.
func syncResponseCookies(
	target cookieAdder, cookies []*http.Cookie, rawURLs ...string,
) error {
	if len(cookies) == 0 {
		return nil
	}
	var fallbackHost string
	for _, rawURL := range rawURLs {
		parsed, err := url.Parse(rawURL)
		if err == nil && parsed.Hostname() != "" {
			fallbackHost = parsed.Hostname()
			break
		}
	}
	seen := map[string]int{}
	var optionalCookies []playwright.OptionalCookie
	for _, cookie := range cookies {
		if cookie == nil || cookie.Name == "" {
			continue
		}
		domain := cookie.Domain
		if domain == "" {
			domain = fallbackHost
		}
		if domain == "" {
			continue
		}
		path := cookie.Path
		if path == "" {
			path = "/"
		}
		optional := playwright.OptionalCookie{
			Name:   cookie.Name,
			Value:  cookie.Value,
			Domain: playwright.String(domain),
			Path:   playwright.String(path),
		}
		if cookie.HttpOnly {
			optional.HttpOnly = playwright.Bool(true)
		}
		if cookie.Secure {
			optional.Secure = playwright.Bool(true)
		}
		switch cookie.SameSite {
		case http.SameSiteDefaultMode:
		case http.SameSiteStrictMode:
			optional.SameSite = playwright.SameSiteAttributeStrict
		case http.SameSiteLaxMode:
			optional.SameSite = playwright.SameSiteAttributeLax
		case http.SameSiteNoneMode:
			optional.SameSite = playwright.SameSiteAttributeNone
		}
		if !cookie.Expires.IsZero() {
			optional.Expires = playwright.Float(float64(cookie.Expires.Unix()))
		} else if cookie.MaxAge < 0 {
			optional.Expires = playwright.Float(float64(time.Now().Add(-time.Hour).Unix()))
		} else if cookie.MaxAge > 0 {
			expires := time.Now().Add(time.Duration(cookie.MaxAge) * time.Second)
			optional.Expires = playwright.Float(float64(expires.Unix()))
		}
		key := cookie.Name + "\x00" + domain + "\x00" + path
		if index, ok := seen[key]; ok {
			optionalCookies[index] = optional
			continue
		}
		seen[key] = len(optionalCookies)
		optionalCookies = append(optionalCookies, optional)
	}
	if len(optionalCookies) == 0 {
		return nil
	}
	return target.AddCookies(optionalCookies)
}

// pageHost returns the normalized host:port key for a URL, with the
// scheme's default port filled in. The same-host gate compares these
// keys, so a request on another port is hostile egress even when the
// hostname matches.
func pageHost(rawURL string) string {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	return hostPortKey(parsed)
}

// HostKey returns the normalized host:port throttle key for a URL,
// empty when the URL has no host. The static crawler uses the same key
// so its fetches and render-bridge fetches share one bucket.
func HostKey(rawURL string) string {
	return pageHost(rawURL)
}

// hostPortKey normalizes a parsed URL to a lowercase host:port key.
func hostPortKey(parsed *url.URL) string {
	host := strings.ToLower(parsed.Hostname())
	if host == "" {
		return ""
	}
	port := parsed.Port()
	if port == "" {
		switch parsed.Scheme {
		case "http":
			port = "80"
		case "https":
			port = "443"
		}
	}
	if port == "" {
		return host
	}
	return host + ":" + port
}
