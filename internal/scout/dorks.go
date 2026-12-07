package scout

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"golang.org/x/time/rate"

	"math/rand/v2"
)

// The dork sources scrape search-engine result pages for hosts inside
// the target. Extraction is structure-agnostic on purpose: a hostname
// regex over the raw body filtered to the target suffix, never markup
// parsing, because markup parsing dies with every engine redesign.
// Block pages are detected by status code plus generic body markers,
// retried once after a backoff, and then end the engine with whatever
// pages were already harvested.

const (
	// browserUserAgent and acceptLanguage disguise the dork fetches.
	// Search engines block non-browser user agents on the first
	// request, so these two sources run with a browser identity while
	// every other sever request keeps the honest one.
	browserUserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) " +
		"AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
	acceptLanguage = "en-US,en;q=0.9"

	// dorkBodyCap bounds one result page's body.
	dorkBodyCap = 8 << 20

	// bingResultsPerPage is the page size requested from Bing; the
	// first= offset advances by the same step.
	bingResultsPerPage = 20

	// ddgResultsPerPage is the documented DuckDuckGo html-endpoint
	// page size; the s offset advances by the same step.
	ddgResultsPerPage = 15

	// mojeekResultsPerPage and braveResultsPerPage are the page sizes
	// the two engines answer with; the s and offset parameters
	// advance by the same steps.
	mojeekResultsPerPage = 10
	braveResultsPerPage  = 20
)

// dorkRetryBackoff is the pause before the single retry of a blocked
// page. A variable so tests can shrink it.
var dorkRetryBackoff = 10 * time.Second

// dorkDomainToken is the placeholder in a config dork template that
// the target replaces.
const dorkDomainToken = "{domain}"

// captchaPattern marks a 200 body as a block page rather than an
// empty result set. Generic strings only: engine markup changes, the
// concept of a captcha does not.
// captchaPattern marks a 200 body as a block page rather than an
// empty result set. Generic strings only: engine markup changes, the
// concept of a captcha does not.
var captchaPattern = regexp.MustCompile(`(?i)unusual traffic|captcha|are you a human`)

// dorkHostPattern matches any dotted name in a result body. The
// target filter happens on the match, not in the pattern: RE2 has no
// lookahead, and anchoring the pattern alone would let a longer
// unrelated host (sub.example.com.evil.io) leak in as a prefix false
// positive.
var dorkHostPattern = regexp.MustCompile(`(?:[a-zA-Z0-9_-]{1,63}\.)+[a-zA-Z0-9_-]{1,63}`)

// inputTagPattern and inputAttrPattern scrape hidden form inputs for
// the DuckDuckGo pagination tokens.
var (
	inputTagPattern  = regexp.MustCompile(`(?i)<input[^>]*>`)
	inputAttrPattern = regexp.MustCompile(`(?i)(name|value)="([^"]*)"`)
)

// dorkEscapeDecode unwraps the scheme escapes of wrapped result links
// before hostname extraction.
var dorkEscapeDecode = strings.NewReplacer("%2F", "/", "%2f", "/", "%3A", ":", "%3a", ":")

// pageFetch performs one dork page request. form carries the POST
// body for pagination continuations; nil means GET. extra carries the
// engine-specific request headers, applied after the browser identity.
// The seam keeps the engines testable without touching the network.
type pageFetch func(
	ctx context.Context, method, rawURL string, form url.Values, extra map[string]string,
) (status int, body []byte, err error)

// pageFetcher adapts an *http.Client to pageFetch with the browser
// identity headers.
func pageFetcher(httpClient *http.Client) pageFetch {
	return func(
		ctx context.Context, method, rawURL string, form url.Values, extra map[string]string,
	) (int, []byte, error) {
		var req *http.Request
		var err error
		if form == nil {
			req, err = http.NewRequestWithContext(ctx, method, rawURL, nil)
		} else {
			req, err = http.NewRequestWithContext(ctx, method, rawURL, strings.NewReader(form.Encode()))
		}
		if err != nil {
			return 0, nil, fmt.Errorf("building request: %w", err)
		}
		req.Header.Set("User-Agent", browserUserAgent)
		req.Header.Set("Accept-Language", acceptLanguage)
		if form != nil {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		for key, value := range extra {
			req.Header.Set(key, value)
		}
		res, err := httpClient.Do(req)
		if err != nil {
			return 0, nil, fmt.Errorf("request: %w", err)
		}
		defer func() { _ = res.Body.Close() }()
		body, err := io.ReadAll(io.LimitReader(res.Body, dorkBodyCap))
		if err != nil {
			return res.StatusCode, nil, fmt.Errorf("body: %w", err)
		}
		return res.StatusCode, body, nil
	}
}

// dorkEngine holds one engine's pacing, per-page request
// construction, and engine-specific request headers. build returns an
// empty rawURL when pagination must stop, with a note explaining why
// if the stop is not a plain exhaustion.
type dorkEngine struct {
	name    string
	pace    float64
	build   func(dork string, page int, prevBody []byte) (method, rawURL string, form url.Values, note string)
	headers map[string]string
}

// ddgEngine walks the DuckDuckGo html endpoint entirely by POST, in
// the shape the ddgs library proved against the anomaly detector
// (ddgs v8.0.2): a minimal payload {q, b, kl} with no vqd/o/api
// fingerprint fields, and the endpoint-specific Referer plus
// Sec-Fetch-User headers a browser navigation would carry. Pagination
// advances by the documented s offset (10 + 15*(page-2)); the hidden
// form tokens on the served page are still preferred when present
// because they track server-side pagination state, with the offset
// arithmetic as the fallback.
func ddgEngine(pace float64) dorkEngine {
	const endpoint = "https://html.duckduckgo.com/html/"
	return dorkEngine{
		name: "duckduckgo",
		pace: pace,
		headers: map[string]string{
			"Referer":        "https://html.duckduckgo.com/",
			"Sec-Fetch-User": "?1",
			"Sec-Fetch-Mode": "navigate",
		},
		build: func(dork string, page int, prevBody []byte) (string, string, url.Values, string) {
			form := url.Values{"q": {dork}, "b": {""}, "kl": {"us-en"}}
			if page > 1 {
				if tokens := formTokens(prevBody); tokens.Get("s") != "" {
					for _, key := range []string{"s", "dc", "vqd"} {
						if value := tokens.Get(key); value != "" {
							form.Set(key, value)
						}
					}
				} else {
					form.Set("s", fmt.Sprintf("%d", 10+(page-2)*ddgResultsPerPage))
				}
			}
			return http.MethodPost, endpoint, form, ""
		},
	}
}

// bingEngine paginates Bing with a plain GET first= offset. The
// market parameters reduce the regional cross-host redirect risk.
func bingEngine(pace float64) dorkEngine {
	return dorkEngine{
		name: "bing",
		pace: pace,
		build: func(dork string, page int, _ []byte) (string, string, url.Values, string) {
			first := (page-1)*bingResultsPerPage + 1
			raw := fmt.Sprintf(
				"https://www.bing.com/search?q=%s&first=%d&count=%d&cc=us&setmkt=en-US",
				url.QueryEscape(dork), first, bingResultsPerPage)
			return http.MethodGet, raw, nil, ""
		},
	}
}

// braveEngine paginates Brave Search with a plain GET offset=
// parameter, in the shape the ddgs library uses: source=web pins the
// web vertical, offset counts pages from zero.
func braveEngine(pace float64) dorkEngine {
	return dorkEngine{
		name: "brave",
		pace: pace,
		headers: map[string]string{
			"Referer":        "https://search.brave.com/",
			"Sec-Fetch-User": "?1",
			"Sec-Fetch-Mode": "navigate",
		},
		build: func(dork string, page int, _ []byte) (string, string, url.Values, string) {
			raw := "https://search.brave.com/search?q=" + url.QueryEscape(dork) + "&source=web"
			if page > 1 {
				raw += fmt.Sprintf("&offset=%d", page-1)
			}
			return http.MethodGet, raw, nil, ""
		},
	}
}

// mojeekEngine paginates Mojeek with a plain GET s= result offset.
// Mojeek runs its own index and answers browser-shaped GETs without
// cookies; the ddgs shape carries a region cookie we skip because the
// extraction is hostname-regex based, locale-independent.
func mojeekEngine(pace float64) dorkEngine {
	return dorkEngine{
		name: "mojeek",
		pace: pace,
		build: func(dork string, page int, _ []byte) (string, string, url.Values, string) {
			raw := "https://www.mojeek.com/search?q=" + url.QueryEscape(dork)
			if page > 1 {
				raw += fmt.Sprintf("&s=%d", (page-1)*mojeekResultsPerPage+1)
			}
			return http.MethodGet, raw, nil, ""
		},
	}
}

// yandexEngine paginates the Yandex site-search endpoint with a
// random searchid, in the shape the ddgs library ships: the endpoint
// serves a plain HTML serp for site-restricted queries without an
// API key, and p= counts pages from zero. The id is drawn once per
// engine construction and pinned across the pagination: a moving id
// would break the server-side session the serp pages belong to.
func yandexEngine(pace float64) dorkEngine {
	searchid := yandexSearchID()
	return dorkEngine{
		name: "yandex",
		pace: pace,
		build: func(dork string, page int, _ []byte) (string, string, url.Values, string) {
			raw := fmt.Sprintf(
				"https://yandex.com/search/site/?text=%s&web=1&searchid=%d",
				url.QueryEscape(dork), searchid)
			if page > 1 {
				raw += fmt.Sprintf("&p=%d", page-1)
			}
			return http.MethodGet, raw, nil, ""
		},
	}
}

// yandexSearchID draws the random site-search id the endpoint
// tolerates: a 7-digit number in the ddgs shape. G404 is excluded
// repo-wide because jitter and shuffle are pacing decisions, and this
// id is the same class: an anti-fingerprint decoy, not security
// randomness.
func yandexSearchID() int {
	return 1000000 + rand.IntN(9000000)
}

// formTokens collects the name/value pairs of every input tag in the
// body, last tag wins, attribute order agnostic.
func formTokens(body []byte) url.Values {
	form := url.Values{}
	for _, tag := range inputTagPattern.FindAll(body, -1) {
		var name, value string
		for _, attr := range inputAttrPattern.FindAllSubmatch(tag, -1) {
			switch strings.ToLower(string(attr[1])) {
			case "name":
				name = string(attr[2])
			case "value":
				value = string(attr[2])
			}
		}
		if name != "" {
			form.Set(name, value)
		}
	}
	return form
}

// dorkFetchers builds the dork source entries for the RunEnum
// fan-out. An empty dork list returns nil: the feature is off.
func dorkFetchers(httpClient *http.Client, target string, opts DorkOptions) []sourceEntry {
	if len(opts.Dorks) == 0 {
		return nil
	}
	fetch := pageFetcher(httpClient)
	all := []dorkEngine{
		ddgEngine(opts.PaceDDG),
		bingEngine(opts.PaceBing),
		braveEngine(opts.PaceBrave),
		mojeekEngine(opts.PaceMojeek),
		yandexEngine(opts.PaceYandex),
	}
	engines := make([]dorkEngine, 0, len(all))
	for _, engine := range all {
		if opts.Engines != nil {
			allowed := false
			for _, name := range opts.Engines {
				if name == engine.name {
					allowed = true
					break
				}
			}
			if !allowed {
				continue
			}
		}
		engines = append(engines, engine)
	}
	out := make([]sourceEntry, 0, len(engines))
	for _, engine := range engines {
		out = append(out, sourceEntry{
			name:    engine.name,
			timeout: time.Duration(opts.TimeoutSeconds) * time.Second,
			run: func(ctx context.Context) ([]string, int, error) {
				return runDorkSource(ctx, fetch, engine, target, opts)
			},
		})
	}
	return out
}

// pacer spaces dork requests by the engine's pace: one token per
// interval, burst 1. Config validation rejects non-positive paces
// before one of these is built.
type pacer struct {
	bucket *rate.Limiter
}

func newPacer(paceSeconds float64) *pacer {
	interval := time.Duration(paceSeconds * float64(time.Second))
	return &pacer{bucket: rate.NewLimiter(rate.Every(interval), 1)}
}

// runDorkSource walks the dork list against one engine and merges the
// harvests. MaxRequests is the hard per-engine ceiling over GET and
// POST both; dorks beyond it are silently not issued, and a ceiling
// hit mid-dork keeps the pages already harvested.
func runDorkSource(
	ctx context.Context, fetch pageFetch, engine dorkEngine, target string, opts DorkOptions,
) ([]string, int, error) {
	all := map[string]struct{}{}
	var notes []string
	requests := 0
	bucket := newPacer(engine.pace)
	for _, dork := range opts.Dorks {
		if requests >= opts.MaxRequests {
			break
		}
		rendered := strings.ReplaceAll(dork, dorkDomainToken, target)
		got, _, spent, dorkNotes := walkDork(ctx, fetch, bucket, engine, rendered, target, opts, opts.MaxRequests-requests)
		requests += spent
		for hostname := range got {
			all[hostname] = struct{}{}
		}
		notes = append(notes, dorkNotes...)
	}
	out := make([]string, 0, len(all))
	for hostname := range all {
		out = append(out, hostname)
	}
	if len(notes) == 0 {
		return out, 0, nil
	}
	return out, 0, errors.New(strings.Join(notes, "; "))
}

// walkDork paginates one rendered dork on one engine. It returns the
// harvested hostnames, the pages fetched, the requests spent, and any
// stop notes. A page yielding no target-anchored hostnames ends the
// walk; a block gets one backoff-and-retry before the walk gives up
// with partial results.
func walkDork(
	ctx context.Context, fetch pageFetch, bucket *pacer, engine dorkEngine,
	dork, target string, opts DorkOptions, budget int,
) (map[string]struct{}, int, int, []string) {
	hostnames := map[string]struct{}{}
	var notes []string
	pages, spent := 0, 0
	var prevBody []byte
	for page := 1; page <= opts.MaxPages; page++ {
		if spent >= budget {
			break
		}
		method, rawURL, form, note := engine.build(dork, page, prevBody)
		if rawURL == "" {
			if note != "" {
				notes = append(notes, note)
			}
			break
		}
		status, body, err := pacedFetch(ctx, fetch, bucket, engine, method, rawURL, form)
		spent++
		if err != nil {
			if ctx.Err() != nil {
				return hostnames, pages, spent, notes
			}
			notes = append(notes, err.Error())
			break
		}
		if blocked, _ := blockReason(engine.name, status, body); blocked {
			if err := waitOut(ctx, dorkRetryBackoff); err != nil {
				return hostnames, pages, spent, notes
			}
			status, body, err = pacedFetch(ctx, fetch, bucket, engine, method, rawURL, form)
			spent++
			if err != nil {
				if ctx.Err() != nil {
					return hostnames, pages, spent, notes
				}
				notes = append(notes, err.Error())
				break
			}
			if blocked, reason := blockReason(engine.name, status, body); blocked {
				notes = append(notes, fmt.Sprintf(
					"blocked by %s after retry (%s), %d pages kept", engine.name, reason, pages))
				break
			}
		}
		found := dorkHostnames(body, target)
		pages++
		if len(found) == 0 {
			break
		}
		for hostname := range found {
			hostnames[hostname] = struct{}{}
		}
		prevBody = body
	}
	return hostnames, pages, spent, notes
}

// pacedFetch waits for the limiter, then performs one page request.
func pacedFetch(
	ctx context.Context, fetch pageFetch, bucket *pacer, engine dorkEngine, method, rawURL string, form url.Values,
) (int, []byte, error) {
	if err := bucket.bucket.Wait(ctx); err != nil {
		return 0, nil, fmt.Errorf("pacing: %w", err)
	}
	return fetch(ctx, method, rawURL, form, engine.headers)
}

// waitOut sleeps for d unless the context ends first.
func waitOut(ctx context.Context, d time.Duration) error {
	select {
	case <-time.After(d):
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// blockReason reports whether a response is an engine block and names
// the signal. DDG serves an anomaly challenge page with a 202; the
// GET-based engines answer 403/429 when rate-limited; any engine may
// serve a captcha under 200.
func blockReason(engineName string, status int, body []byte) (bool, string) {
	switch {
	case engineName == "duckduckgo" && status == http.StatusAccepted:
		return true, "anomaly page"
	case engineName != "duckduckgo" &&
		(status == http.StatusForbidden || status == http.StatusTooManyRequests):
		return true, fmt.Sprintf("http %d", status)
	case status == http.StatusOK && captchaPattern.Match(body):
		return true, "captcha page"
	}
	return false, ""
}

// dorkHostnames extracts the hostnames inside the target from a
// result body: any dotted name, lowercased, filtered to the target
// suffix. Wrapped uddg= links are made readable first: the scheme
// escapes (%3A%2F%2F) are decoded so the encoded form's trailing F
// cannot absorb into the hostname label.
func dorkHostnames(body []byte, target string) map[string]struct{} {
	suffix := "." + target
	found := map[string]struct{}{}
	decoded := dorkEscapeDecode.Replace(string(body))
	for _, match := range dorkHostPattern.FindAllString(decoded, -1) {
		hostname := strings.ToLower(match)
		if strings.HasSuffix(hostname, suffix) {
			found[hostname] = struct{}{}
		}
	}
	return found
}
