// Package fetch owns the shared HTTP behavior: per-stage clients, the
// same-host redirect policy, body caps, and content typing. Every
// outbound GET of the server goes through this package so pacing,
// redirect handling, and truncation stay uniform.
package fetch

import (
	"context"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// sentinel errors the pulse classification and callers rely on.
var (
	// ErrSelfRedirect marks a redirect chain that answers itself: the
	// fingerprint of an unpublished page whose target was deleted.
	ErrSelfRedirect = errors.New("self-redirect")
	// ErrCrossHostRedirect is recorded, never followed.
	ErrCrossHostRedirect = errors.New("cross-host redirect")
)

// CrossHostRedirectError carries the source and destination hosts of a
// redirect chain that left the initial host or attempted a same-host
// https-to-http downgrade. Unwrap yields ErrCrossHostRedirect so
// callers can classify and extract in one pass.
type CrossHostRedirectError struct {
	From string
	To   string
}

func (e *CrossHostRedirectError) Error() string {
	return fmt.Sprintf("%s: %s -> %s", ErrCrossHostRedirect, e.From, e.To)
}

// Unwrap exposes the policy sentinel to errors.Is.
func (e *CrossHostRedirectError) Unwrap() error {
	return ErrCrossHostRedirect
}

// redirectDrainBytes bounds how much of a redirect response body is
// drained so the connection returns to the pool.
const redirectDrainBytes = 4 << 10

// Client wraps http.Client with the sever defaults.
type Client struct {
	HTTP         *http.Client
	noFollowHTTP *http.Client
	userAgent    string
	maxBodyBytes int64
	timeout      time.Duration
	// headers are the identity headers and hostPredicate decides
	// which request hosts they ride. Both come from the composition
	// root; an empty list or nil predicate preserves the bare header
	// set.
	headers       []Header
	hostPredicate func(host string) bool
}

// Header is one configured identity header.
type Header struct {
	Name  string
	Value string
}

// Config captures what varies between stages.
type Config struct {
	UserAgent    string
	Timeout      time.Duration
	MaxBodyBytes int64
	// MaxRedirectHops bounds same-host redirect following.
	MaxRedirectHops int
	// Headers are identity headers attached to in-scope requests.
	Headers []Header
	// HeaderHostPredicate decides which request hosts carry the
	// identity headers. Nil or empty Headers means the headers never
	// fire.
	HeaderHostPredicate func(host string) bool
}

// New builds one client. The redirect policy follows redirects within
// the initial URL's host, records cross-host redirects without
// following, and surfaces self-redirects as the sentinel error.
func New(cfg Config) *Client {
	transport := &http.Transport{
		MaxIdleConns:        32,
		MaxIdleConnsPerHost: 8,
		IdleConnTimeout:     60 * time.Second,
	}
	client := &Client{
		HTTP: &http.Client{
			Transport: transport,
			Timeout:   cfg.Timeout,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return redirectPolicy(req, via, cfg.MaxRedirectHops)
			},
		},
		// Built once: GetNoFollow fires per archived URL and the client
		// is immutable, so per-call construction was pure waste.
		noFollowHTTP: &http.Client{
			Transport: transport,
			Timeout:   cfg.Timeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		userAgent:     cfg.UserAgent,
		maxBodyBytes:  cfg.MaxBodyBytes,
		timeout:       cfg.Timeout,
		headers:       cfg.Headers,
		hostPredicate: cfg.HeaderHostPredicate,
	}
	return client
}

// redirectPolicy is the CheckRedirect closure body, extracted for
// testing.
func redirectPolicy(req *http.Request, via []*http.Request, maxHops int) error {
	if len(via) == 0 {
		return nil
	}
	first := via[0].URL
	current := req.URL
	if strings.EqualFold(current.Host, first.Host) && current.Scheme == first.Scheme {
		if len(via) > maxHops {
			return fmt.Errorf("%w: exceeded %d hops", ErrSelfRedirect, maxHops)
		}
		return nil
	}
	// Cross-host redirect: the sentinel stops the chain (the stdlib
	// attaches the prior response to the returned error and closes its
	// body), so the caller distinguishes via Get's result instead of
	// receiving the response directly. The scheme check on the same-host
	// branch also refuses an https-to-http downgrade.
	return &CrossHostRedirectError{From: first.Host, To: current.Host}
}

// Result captures everything the crawl, pulse, and mining layers need.
type Result struct {
	URL         string
	FinalURL    string
	StatusCode  int
	ContentType string
	Body        []byte
	Truncated   bool
	Error       error
	// Headers is the final response's header set. Wall-marker
	// matching reads it; every other consumer keeps using the
	// pre-parsed ContentType.
	Headers http.Header
	// SetCookies carries every Set-Cookie parsed from the redirect
	// chain and the final response, with attributes preserved.
	SetCookies []*http.Cookie
	// RedirectedTo is set when the last response was a same-host
	// redirect that the chain stopped on.
	RedirectedTo string
}

// Get performs one GET with the body cap. Errors carry the URL and the
// wrapped policy sentinel so classification can distinguish loop from
// transport failure.
func (c *Client) Get(ctx context.Context, rawURL string) (Result, error) {
	return c.GetWithCap(ctx, rawURL, c.maxBodyBytes)
}

// GetWithCap performs one GET with an explicit body cap; bundle fetches
// pass the larger bundle cap.
func (c *Client) GetWithCap(ctx context.Context, rawURL string, maxBytes int64) (Result, error) {
	return c.getWithCap(ctx, rawURL, maxBytes, nil)
}

// GetWithCapHeaders performs one GET with an explicit body cap and
// extra request headers. Configured identity headers and the client
// User-Agent and Accept headers win over an extra header of the same
// name; redirect cookie carry-over is handled by
// GetWithCapHeadersRedirect.
func (c *Client) GetWithCapHeaders(
	ctx context.Context, rawURL string, maxBytes int64, headers http.Header,
) (Result, error) {
	return c.getWithCap(ctx, rawURL, maxBytes, headers)
}

// GetWithCapHeadersRedirect performs one GET with an explicit body cap,
// extra request headers, and same-host redirect cookie carry-over: each
// redirect response's Set-Cookie values are merged last-wins into the
// single Cookie header of the next hop, and every cookie from the
// chain returns in Result.SetCookies. No stdlib jar is attached, so a
// replayed browser Cookie header is never duplicated with jar values.
func (c *Client) GetWithCapHeadersRedirect(
	ctx context.Context, rawURL string, maxBytes int64, headers http.Header,
) (Result, error) {
	httpClient := *c.HTTP
	var redirectCookies []*http.Cookie
	originalCheck := httpClient.CheckRedirect
	httpClient.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if req.Response != nil {
			cookies := req.Response.Cookies()
			redirectCookies = append(redirectCookies, cookies...)
			mergeRedirectCookies(req, cookies)
		}
		if originalCheck != nil {
			return originalCheck(req, via)
		}
		return nil
	}
	result, err := c.getWithCapOn(ctx, &httpClient, rawURL, maxBytes, headers)
	if err == nil {
		result.SetCookies = append(redirectCookies, result.SetCookies...)
	}
	return result, err
}

// mergeRedirectCookies rewrites req's Cookie header with the previous
// hop's cookies overlaid by the redirect response's cookies, last-wins
// per name, so a rotated session replaces the stale value instead of
// sending both.
func mergeRedirectCookies(req *http.Request, set []*http.Cookie) {
	if len(set) == 0 {
		return
	}
	order := make([]string, 0, len(set))
	values := make(map[string]string, len(set))
	add := func(name, value string) {
		if name == "" {
			return
		}
		if _, ok := values[name]; !ok {
			order = append(order, name)
		}
		values[name] = value
	}
	for _, cookie := range req.Cookies() {
		add(cookie.Name, cookie.Value)
	}
	for _, cookie := range set {
		add(cookie.Name, cookie.Value)
	}
	if len(order) == 0 {
		req.Header.Del("Cookie")
		return
	}
	parts := make([]string, 0, len(order))
	for _, name := range order {
		parts = append(parts, name+"="+values[name])
	}
	req.Header.Del("Cookie")
	req.Header.Set("Cookie", strings.Join(parts, "; "))
}

func (c *Client) getWithCap(
	ctx context.Context, rawURL string, maxBytes int64, extraHeaders http.Header,
) (Result, error) {
	return c.getWithCapOn(ctx, c.HTTP, rawURL, maxBytes, extraHeaders)
}

func (c *Client) getWithCapOn(
	ctx context.Context, httpClient *http.Client, rawURL string, maxBytes int64,
	extraHeaders http.Header,
) (Result, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return Result{URL: rawURL, Error: err}, fmt.Errorf("building request for %s: %w", rawURL, err)
	}
	for name, values := range extraHeaders {
		for _, value := range values {
			req.Header.Add(name, value)
		}
	}
	req.Header.Set("User-Agent", c.userAgent)
	req.Header.Set("Accept", "*/*")
	c.setIdentityHeaders(req)

	res, err := httpClient.Do(req)
	if err != nil {
		policyErr := classifyPolicyError(err)
		return Result{
			URL:        rawURL,
			StatusCode: statusCodeFrom(err),
			Error:      policyErr,
		}, fmt.Errorf("fetching %s: %w", rawURL, policyErr)
	}
	defer func() { _ = res.Body.Close() }()

	body, truncated, readErr := readBody(res.Body, maxBytes)
	// A truncated body strands the connection: drain a bounded slice
	// so small overflows return to the keep-alive pool instead of
	// being discarded.
	if res.ContentLength > maxBytes {
		_, _ = io.CopyN(io.Discard, res.Body, redirectDrainBytes)
	}
	result := Result{
		URL:         rawURL,
		FinalURL:    res.Request.URL.String(),
		StatusCode:  res.StatusCode,
		ContentType: res.Header.Get("Content-Type"),
		Body:        body,
		Truncated:   truncated,
		Headers:     res.Header,
		SetCookies:  res.Cookies(),
	}
	if readErr != nil {
		result.Error = readErr
		return result, fmt.Errorf("reading %s: %w", rawURL, readErr)
	}
	return result, nil
}

// GetNoFollow performs one GET with redirects disabled, recording the
// redirect target instead of following it. Pulse uses this so archived
// URLs classify redirect without chasing every hop.
func (c *Client) GetNoFollow(ctx context.Context, rawURL string) (Result, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return Result{URL: rawURL, Error: err}, fmt.Errorf("building request for %s: %w", rawURL, err)
	}
	req.Header.Set("User-Agent", c.userAgent)
	req.Header.Set("Accept", "*/*")
	c.setIdentityHeaders(req)

	res, err := c.noFollowHTTP.Do(req)
	if err != nil {
		return Result{URL: rawURL, StatusCode: statusCodeFrom(err), Error: err},
			fmt.Errorf("fetching %s: %w", rawURL, err)
	}
	defer func() { _ = res.Body.Close() }()

	if isRedirectStatus(res.StatusCode) {
		// Drain a bounded slice so the keep-alive connection returns
		// to the pool instead of being discarded with the body.
		_, _ = io.CopyN(io.Discard, res.Body, redirectDrainBytes)
		location := res.Header.Get("Location")
		if location != "" {
			// Resolve the Location against the request URL: a
			// relative Location header is legal HTTP and the
			// consumer of RedirectedTo compares hosts on it.
			if parsed, err := url.Parse(location); err == nil {
				if resolved := req.URL.ResolveReference(parsed); resolved != nil {
					location = resolved.String()
				}
			}
		}
		return Result{
			URL:          rawURL,
			StatusCode:   res.StatusCode,
			ContentType:  res.Header.Get("Content-Type"),
			RedirectedTo: location,
		}, nil
	}

	body, truncated, readErr := readBody(res.Body, c.maxBodyBytes)
	result := Result{
		URL:         rawURL,
		FinalURL:    rawURL,
		StatusCode:  res.StatusCode,
		ContentType: res.Header.Get("Content-Type"),
		Body:        body,
		Truncated:   truncated,
		Headers:     res.Header,
	}
	if readErr != nil {
		result.Error = readErr
		return result, fmt.Errorf("reading %s: %w", rawURL, readErr)
	}
	return result, nil
}

// classifyPolicyError unwraps the URL errors the stdlib produces for
// CheckRedirect failures so callers can errors.Is against the
// sentinels.
func classifyPolicyError(err error) error {
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		return urlErr.Err
	}
	return err
}

// statusCodeFrom extracts the HTTP status from a transport error when
// the stdlib embedded one. CheckRedirect-sourced failures (the policy
// sentinels) carry no status carrier, so those return 0.
func statusCodeFrom(err error) int {
	var urlErr *url.Error
	if !errors.As(err, &urlErr) {
		return 0
	}
	var statusErr interface{ StatusCode() int }
	if errors.As(urlErr.Err, &statusErr) {
		return statusErr.StatusCode()
	}
	return 0
}

// isRedirectStatus reports whether the status is one the redirect
// policies act on.
func isRedirectStatus(status int) bool {
	switch status {
	case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther,
		http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
		return true
	}
	return false
}

// setIdentityHeaders attaches the configured identity headers when
// the request host satisfies the predicate. Same-host redirect chains
// carry request headers automatically; cross-host redirects are never
// followed, so a header cannot leak past its host through a hop.
func (c *Client) setIdentityHeaders(req *http.Request) {
	if len(c.headers) == 0 || c.hostPredicate == nil {
		return
	}
	if !c.hostPredicate(req.URL.Hostname()) {
		return
	}
	for _, header := range c.headers {
		req.Header.Set(header.Name, header.Value)
	}
}

func readBody(body io.Reader, max int64) ([]byte, bool, error) {
	if max <= 0 {
		return nil, false, errors.New("max body bytes must be positive")
	}
	data, err := io.ReadAll(io.LimitReader(body, max))
	if err != nil {
		return nil, false, err
	}
	if int64(len(data)) < max {
		return data, false, nil
	}
	var probe [1]byte
	n, probeErr := io.ReadFull(body, probe[:])
	if n > 0 {
		return data, true, nil
	}
	if probeErr != nil && !errors.Is(probeErr, io.EOF) &&
		!errors.Is(probeErr, io.ErrUnexpectedEOF) {
		return nil, false, probeErr
	}
	return data, false, nil
}

// IsHTML reports whether a content type value names an HTML flavor.
func IsHTML(contentType string) bool {
	mediaType := parseMediaType(contentType)
	return strings.Contains(mediaType, "text/html") ||
		strings.Contains(mediaType, "application/xhtml")
}

// ParseContentType normalizes a Content-Type header to its bare media
// type (lowercase, parameters stripped), empty when absent.
func ParseContentType(contentType string) string {
	return parseMediaType(contentType)
}

// parseMediaType strips parameters once, tolerating malformed values.
func parseMediaType(contentType string) string {
	if contentType == "" {
		return ""
	}
	mediaType, _, err := mime.ParseMediaType(contentType)
	if err != nil {
		return strings.ToLower(contentType)
	}
	return strings.ToLower(mediaType)
}

// IsRedirectStatus exposes the redirect predicate to the pulse layer.
func IsRedirectStatus(status int) bool {
	return isRedirectStatus(status)
}

// RedirectTarget extracts the redirect destination from an error chain
// carrying a CrossHostRedirectError for an actual host change. ok is
// false for any other error, including non-cross-host failures, nil,
// and a same-host scheme downgrade (From == To), which never left the
// host.
func RedirectTarget(err error) (target string, ok bool) {
	var redirect *CrossHostRedirectError
	if !errors.As(err, &redirect) || redirect.To == "" ||
		strings.EqualFold(redirect.From, redirect.To) {
		return "", false
	}
	return redirect.To, true
}
