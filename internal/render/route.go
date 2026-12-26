package render

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/mxschmitt/playwright-go"

	"github.com/forria64/sever/internal/fetch"
)

// abortBlockedByClient is Playwright's accepted abort error code for
// policy-blocked requests. Playwright rejects unknown codes and leaves
// the route unhandled, so the code must come from its fixed vocabulary.
const abortBlockedByClient = "blockedbyclient"

// skippedResponseHeaders are response headers the fulfill bridge never
// forwards: hop-by-hop headers are meaningless across the bridge, and
// content-length would contradict a body capped by the fetch client
// (Playwright recomputes it from the fulfilled body).
var skippedResponseHeaders = map[string]bool{
	"connection":        true,
	"keep-alive":        true,
	"proxy-connection":  true,
	"transfer-encoding": true,
	"upgrade":           true,
	"content-length":    true,
}

// attachInterception wires the fetch bridge onto a render context:
// every HTTP request the context's pages make is serviced through the
// fetch client, and WebSocket connections are closed on open because
// the HTTP interception never sees them.
func (e *Engine) attachInterception(
	browserContext playwright.BrowserContext,
	renderCtx context.Context,
) error {
	if err := browserContext.Route("**/*", func(route playwright.Route) {
		e.serviceRequest(renderCtx, route)
	}); err != nil {
		return fmt.Errorf("registering route interception: %w", err)
	}
	// The catch-all WebSocket route: the handler closes the socket
	// before any application data flows, and because the route is
	// handled without ConnectToServer, no server connection is
	// established at all.
	if err := browserContext.RouteWebSocket("**/*", func(route playwright.WebSocketRoute) {
		route.Close()
	}); err != nil {
		return fmt.Errorf("registering websocket interception: %w", err)
	}
	return nil
}

// serviceRequest services one intercepted request: the GET-only law,
// the same-host gate, the per-render budget, the per-host throttle,
// the replayed Cookie header, and the fetch client with its caps and
// redirect policy. Every failure aborts the route; the browser is
// never handed a redirect response.
func (e *Engine) serviceRequest(renderCtx context.Context, route playwright.Route) {
	budget := contextBudget(renderCtx)
	if budget == nil {
		_ = route.Abort(abortBlockedByClient)
		return
	}

	request := route.Request()
	rawURL := request.URL()
	parsed, err := url.Parse(rawURL)
	if err != nil || !sameHost(rawURL, requestPageHost(renderCtx)) {
		// A cross-host request is hostile egress: abort it.
		_ = route.Abort(abortBlockedByClient)
		return
	}
	if request.Method() != http.MethodGet {
		// The fetch law is GET-only: a page-triggered POST never
		// becomes a fetch call, it is closed at the fence.
		_ = route.Abort(abortBlockedByClient)
		return
	}
	isNavigation := isMainFrameNavigation(request)
	navigationGeneration := budget.navigationGeneration()
	if !budget.claim() {
		_ = route.Abort(abortBlockedByClient)
		return
	}
	if err := e.throttle.Wait(renderCtx, hostPortKey(parsed)); err != nil {
		_ = route.Abort(abortBlockedByClient)
		return
	}
	requestHeaders, headersErr := request.AllHeaders()
	if headersErr != nil {
		_ = route.Abort(abortBlockedByClient)
		return
	}
	extraHeaders := http.Header{}
	for name, value := range requestHeaders {
		if strings.EqualFold(name, "cookie") && value != "" {
			extraHeaders.Set("Cookie", value)
		}
	}

	result, fetchErr := e.client.GetWithCapHeadersRedirect(
		renderCtx, rawURL, e.bodyCap, extraHeaders)
	if fetchErr != nil || result.Error != nil {
		// Same-host redirects never reach here (the client follows
		// them to the terminal hop); a cross-host redirect is the
		// hostile hop, so abort rather than fulfill. The destination
		// is recorded as evidence: the static crawl sees cross-host
		// redirects on the page request, while a same-host request
		// made only by the rendered page can answer one the static
		// crawl never observed.
		for _, candidate := range []error{fetchErr, result.Error} {
			if target, ok := fetch.RedirectTarget(candidate); ok {
				budget.recordRedirect(target)
				break
			}
		}
		_ = route.Abort(abortBlockedByClient)
		return
	}

	if isNavigation {
		budget.recordNavigation(navigationResponse{
			FinalURL:    result.FinalURL,
			StatusCode:  result.StatusCode,
			ContentType: result.ContentType,
			Headers:     result.Headers,
			Body:        result.Body,
			Cookies:     result.SetCookies,
			Truncated:   result.Truncated,
		}, navigationGeneration)
	}

	if err := route.Fulfill(fulfillOptions(result)); err != nil {
		_ = route.Abort(abortBlockedByClient)
	}
}

// isMainFrameNavigation reports whether the request is the main
// document navigation; subframe navigations never own the rendered
// row's status or wall classification.
func isMainFrameNavigation(request playwright.Request) bool {
	if !request.IsNavigationRequest() {
		return false
	}
	frame := request.Frame()
	if frame == nil {
		// Navigation before the frame exists is the initial main-frame
		// navigation; there is no parent to distinguish it from.
		return true
	}
	return frame.ParentFrame() == nil
}

// fulfillOptions converts a fetch outcome into Playwright fulfill
// options. Response headers are forwarded so browser-side policy (CSP,
// security headers, cookies) matches the real response, and
// ContentType stays nil when the response had none so the bridge never
// emits an empty content-type header.
func fulfillOptions(result fetch.Result) playwright.RouteFulfillOptions {
	fulfill := playwright.RouteFulfillOptions{
		Status: playwright.Int(result.StatusCode),
		Body:   result.Body,
	}
	if result.ContentType != "" {
		fulfill.ContentType = playwright.String(result.ContentType)
	}
	if headers := flattenResponseHeaders(result.Headers); len(headers) > 0 {
		fulfill.Headers = headers
	}
	return fulfill
}

// flattenResponseHeaders maps a multi-value response header set to the
// single-value map Playwright accepts. Multi-value headers join with
// ", " except set-cookie, which Playwright splits back on newlines so
// every cookie reaches the browser as its own header.
func flattenResponseHeaders(headers http.Header) map[string]string {
	if len(headers) == 0 {
		return nil
	}
	flat := make(map[string]string, len(headers))
	for name, values := range headers {
		lower := strings.ToLower(name)
		if skippedResponseHeaders[lower] || len(values) == 0 {
			continue
		}
		joined := strings.Join(values, ", ")
		if lower == "set-cookie" {
			joined = strings.Join(values, "\n")
		}
		if joined == "" {
			continue
		}
		flat[lower] = joined
	}
	if len(flat) == 0 {
		return nil
	}
	return flat
}
