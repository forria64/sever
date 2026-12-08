package scout

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"slices"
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

	// mojeekResultsPerPage is the page size Mojeek answers with; the
	// s offset advances by the same step.
	mojeekResultsPerPage = 10
)

// dorkRetryBackoff is the pause before the single retry of a blocked
// page. It travels as a walkDork parameter; tests pass their own value
// instead of mutating a shared variable.
const dorkRetryBackoff = 10 * time.Second

// dorkDomainToken is the placeholder in a config dork template that
// the target replaces.
const dorkDomainToken = "{domain}"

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

// dorkEngine holds one engine's pacing, per-page request construction,
// engine-specific request headers, block classification, and an
// optional prepare hook that runs once before the engine's walk
// (Mojeek's captcha solve). build returns an empty rawURL when
// pagination must stop, with a note explaining why if the stop is not
// a plain exhaustion.
type dorkEngine struct {
	name    string
	pace    float64
	build   func(dork string, page int, prevBody []byte) (method, rawURL string, form url.Values, note string)
	headers map[string]string
	prepare func(ctx context.Context, fetch pageFetch) error
	// blocksOn202 marks the POST-shaped engines whose anomaly page
	// answers 202 instead of the GET engines' 403/429. The block
	// policy lives here so a new engine port cannot inherit the wrong
	// rule by name-matching.
	blocksOn202 bool
}

// ddgEngine walks the DuckDuckGo html endpoint entirely by POST, in
// the shape the ddgs library proved against the anomaly detector
// (ddgs v8.0.2): a minimal payload {q, b, kl} with no vqd/o/api
// fingerprint fields, and the endpoint-specific Referer plus
// Sec-Fetch-User headers a browser navigation would carry. Pagination
// resubmits the hidden form tokens (s, dc, vqd) extracted from the
// served page; without vqd the walk stops, because a vqd-less page-2
// request is the conclusive bot signal DDG's blocker keys on and
// every such request burns IP reputation. The TLS layer carries the
// Chrome ClientHello (fingerprintTransport) paired with the Chrome
// browserUserAgent: the hello and the UA are one identity, and a
// mixed pairing is the mismatch the detector scores hardest.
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
		blocksOn202: true,
		build: func(dork string, page int, prevBody []byte) (string, string, url.Values, string) {
			form := url.Values{"q": {dork}, "b": {""}, "kl": {"us-en"}}
			if page > 1 {
				tokens := formTokens(prevBody)
				if tokens.Get("vqd") == "" || tokens.Get("s") == "" {
					// Paginating without vqd is an explicit bot
					// signal to DDG (their blocker treats a page-2
					// request without it as conclusive) that costs
					// IP reputation. Stopping the walk here is the
					// conservative move the SearXNG engine makes.
					return "", "", nil,
						fmt.Sprintf("pagination ended after page %d: no form tokens", page-1)
				}
				for _, key := range []string{"s", "dc", "vqd"} {
					if value := tokens.Get(key); value != "" {
						form.Set(key, value)
					}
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

// mojeekEngine paginates Mojeek with a plain GET s= result offset,
// never on the first page: an explicit s=0 there triggers Mojeek's
// rate limiter (pinned by the SearXNG implementation). The prepare
// hook solves the ALTCHA proof-of-work captcha Mojeek serves to
// automated traffic and plants the resulting chllg cookie in the
// dork fetcher's cookie jar, so the walk's requests carry session
// state the plain requests lack.
func mojeekEngine(pace float64) dorkEngine {
	return dorkEngine{
		name: "mojeek",
		pace: pace,
		headers: map[string]string{
			"Referer": "https://www.mojeek.com/",
		},
		prepare: prepareMojeek,
		build: func(dork string, page int, _ []byte) (string, string, url.Values, string) {
			raw := "https://www.mojeek.com/search?q=" + url.QueryEscape(dork)
			if page > 1 {
				raw += fmt.Sprintf("&s=%d", (page-1)*mojeekResultsPerPage)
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

// Mojeek's automated-traffic gate is an ALTCHA proof-of-work: the
// captcha challenge is a PBKDF2 derivation the client must grind
// through, and the solved token becomes the chllg cookie that
// authenticates the search requests. The shape and the solver loop
// mirror the SearXNG implementation, which is the maintained public
// reference; a stale or missing token gets a captcha page under 200
// that blockReason catches.

const (
	// mojeekBaseURL is the site root for search, captcha, and cookie
	// scoping.
	mojeekBaseURL = "https://www.mojeek.com"

	// altchaMaxCounter bounds the proof-of-work grind: the SearXNG
	// reference solver gives up at 1000 iterations, but live Mojeek
	// challenges exceeded that twice against the same keyPrefix
	// length, so the bound follows the challenge's own maxnumber (the
	// ALTCHA spec's ceiling) clamped to a hard cap. The hard cap keeps
	// a pathological challenge from grinding a crawl worker for
	// minutes.
	altchaMaxCounter = 10000

	// altchaMaxCost and altchaMaxKeyLength bound the PBKDF2 grind's
	// per-candidate cost: Cost is the HMAC iteration count and
	// KeyLength the output size, both challenge-supplied, so a hostile
	// endpoint inflating either defeats the maxnumber cap's protection
	// without these clamps. Values exceeding the caps fail the solve.
	altchaMaxCost      = 10000
	altchaMaxKeyLength = 64

	// altchaMinTime and altchaMaxTime mimic the human solve time the
	// ALTCHA widget reports alongside the proof.
	altchaMinTime = 100
	altchaMaxTime = 200
)

// prepareMojeek solves the ALTCHA challenge and plants the chllg
// cookie into the fetcher's cookie jar. Failure is reported, not
// swallowed: the engine's walk still runs and the captcha page it
// meets lands in the source-problem notes.
func prepareMojeek(ctx context.Context, fetch pageFetch) error {
	challenge, err := fetchAltchaChallenge(ctx, fetch)
	if err != nil {
		return err
	}
	if challenge.MaxNumber < 1 {
		return fmt.Errorf("invalid altcha challenge (maxnumber %d)", challenge.MaxNumber)
	}
	derivedKey, counter, ok := solveAltcha(challenge)
	if !ok {
		return fmt.Errorf("altcha proof-of-work exceeded the solver bound (maxnumber %d)", challenge.MaxNumber)
	}
	if err := verifyAltcha(ctx, fetch, challenge, derivedKey, counter); err != nil {
		return err
	}
	return nil
}

// altchaChallenge mirrors the JSON the challenge endpoint serves.
// The algorithm field reads like "PBKDF2/SHA-256"; only the hash part
// is consumed, and unsupported algorithms fail the solve.
type altchaChallenge struct {
	Algorithm  string `json:"algorithm"`
	Salt       string `json:"salt"`
	Nonce      string `json:"nonce"`
	Cost       int    `json:"cost"`
	KeyLength  int    `json:"keyLength"`
	KeyPrefix  string `json:"keyPrefix"`
	MaxNumber  int    `json:"maxnumber"`
	Signature  string `json:"signature"`
	Challenge_ string `json:"challenge"`
}

// fetchAltchaChallenge GETs the challenge endpoint and decodes the
// JSON body.
func fetchAltchaChallenge(ctx context.Context, fetch pageFetch) (*altchaChallenge, error) {
	status, body, err := fetch(ctx, http.MethodGet, mojeekBaseURL+"/captcha/challenge", nil, nil)
	if err != nil {
		return nil, fmt.Errorf("challenge request: %w", err)
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("challenge request: http %d", status)
	}
	var challenge altchaChallenge
	if err := json.Unmarshal(body, &challenge); err != nil {
		return nil, fmt.Errorf("challenge decode: %w", err)
	}
	return &challenge, nil
}

// solveAltcha grinds the PBKDF2 derivation until the derived key
// starts with the challenge's keyPrefix, mirroring the ALTCHA spec
// and the SearXNG solver. The counter encodes as big-endian uint32
// appended to the nonce. The bound is the challenge's own maxnumber
// clamped to altchaMaxCounter: an inflated maxnumber gets the hard
// cap, and one whose prefix needs more than the cap fails the solve.
// A maxnumber below one empties the answer space [0, maxnumber) and
// the grind range with it - prepareMojeek rejects that shape before
// the solve, and reached directly the result is unsolved.
func solveAltcha(challenge *altchaChallenge) (derivedKey string, counter int, solved bool) {
	limit := min(challenge.MaxNumber, altchaMaxCounter)
	if challenge.Cost > altchaMaxCost || challenge.KeyLength > altchaMaxKeyLength {
		return "", 0, false
	}
	nonce, err := hex.DecodeString(challenge.Nonce)
	if err != nil {
		return "", 0, false
	}
	salt, err := hex.DecodeString(challenge.Salt)
	if err != nil {
		return "", 0, false
	}
	keyPrefix, err := hex.DecodeString(challenge.KeyPrefix)
	if err != nil {
		return "", 0, false
	}
	algorithm := strings.ToLower(strings.TrimPrefix(
		strings.ToLower(challenge.Algorithm), "pbkdf2/"))
	algorithm = strings.ReplaceAll(algorithm, "-", "")
	if algorithm != "sha256" {
		// Only the algorithm the SearXNG reference handles is
		// implemented; anything else fails the solve.
		return "", 0, false
	}
	for counter := range limit {
		secret := append(append([]byte{}, nonce...),
			byte(counter>>24), byte(counter>>16), byte(counter>>8), byte(counter&0xff))
		key := pbkdf2Sha256(secret, salt, challenge.Cost, challenge.KeyLength)
		if bytes.HasPrefix(key, keyPrefix) {
			return hex.EncodeToString(key), counter, true
		}
	}
	return "", 0, false
}

// pbkdf2Sha256 is the PBKDF2-HMAC-SHA256 loop from RFC 2898 with a
// single output block, hand-rolled because x/crypto would be the only
// dependency for one call site.
func pbkdf2Sha256(secret, salt []byte, iterations, keyLength int) []byte {
	blocks := (keyLength + sha256.Size - 1) / sha256.Size
	out := make([]byte, 0, blocks*sha256.Size)
	for block := 1; block <= blocks; block++ {
		// U1 = HMAC(secret, salt || INT(block))
		mac := hmac.New(sha256.New, secret)
		mac.Write(salt)
		mac.Write([]byte{byte(block >> 24), byte(block >> 16), byte(block >> 8), byte(block)})
		u := mac.Sum(nil)
		t := append([]byte{}, u...)
		for i := 1; i < iterations; i++ {
			mac.Reset()
			mac.Write(u)
			u = mac.Sum(u[:0])
			for j := range u {
				t[j] ^= u[j]
			}
		}
		out = append(out, t...)
	}
	return out[:keyLength]
}

// verifyAltcha posts the solution to the verify endpoint as the
// multipart altcha field the widget uses, in the SearXNG shape. The
// verify response sets the chllg cookie; the cookie jar on the dork
// client captures it, and the walk's requests carry it.
func verifyAltcha(
	ctx context.Context, fetch pageFetch, challenge *altchaChallenge, derivedKey string, counter int,
) error {
	solution := map[string]any{
		"challenge": challenge,
		"solution": map[string]any{
			"counter":    counter,
			"derivedKey": derivedKey,
			"time":       altchaMinTime + rand.IntN(altchaMaxTime-altchaMinTime+1),
		},
	}
	payload, err := json.Marshal(solution)
	if err != nil {
		return fmt.Errorf("solution encode: %w", err)
	}
	form := url.Values{"altcha": {base64.StdEncoding.EncodeToString(payload)}}
	status, _, err := fetch(ctx, http.MethodPost, mojeekBaseURL+"/captcha/verify", form, nil)
	if err != nil {
		return fmt.Errorf("verify request: %w", err)
	}
	if status != http.StatusOK {
		return fmt.Errorf("verify request: http %d", status)
	}
	return nil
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
// fan-out. An empty dork list returns nil: the feature is off. The
// shared client is shallow-copied with a dedicated cookie jar: dork
// engines are the only consumers that need session state (Mojeek's
// chllg token), and isolating the jar keeps that state from leaking
// into the other enum sources sharing the client's transport.
func dorkFetchers(httpClient *http.Client, target string, opts DorkOptions) []sourceEntry {
	if len(opts.Dorks) == 0 {
		return nil
	}
	out := make([]sourceEntry, 0, len(selectDorkEngines(opts)))
	for _, engine := range selectDorkEngines(opts) {
		// dorkClient carries the parroted Chrome TLS fingerprint: the
		// browser user agent and the ClientHello are one identity (searxng
		// issue 6931), so the dork exchanges open TLS with a Chrome
		// hello. Each engine gets its own client: the fingerprint transport
		// lends its negotiated connection per request, and engines fan out
		// concurrently, so a shared client would cross-wire connections
		// between engines. The dedicated cookie jar keeps session state
		// (Mojeek's chllg token, DDG's vqd flow) per engine.
		engineClient, ok := dorkClient(httpClient)
		if !ok {
			continue
		}
		fetch := pageFetcher(engineClient)
		out = append(out, dorkEntry(engine, fetch, target, opts))
	}
	return out
}

// dorkClient builds one engine's fingerprinted HTTP client from the
// shared enum client. The cookie jar construction cannot fail with
// the default (empty) public-suffix list; the error is collapsed to
// the package convention of an unusable client, reported by the
// boolean so the engine is dropped rather than run cookieless.
func dorkClient(httpClient *http.Client) (*http.Client, bool) {
	jar, jarErr := cookiejar.New(nil)
	if jarErr != nil {
		return nil, false
	}
	client := &http.Client{Jar: jar}
	if httpClient != nil {
		client.Timeout = httpClient.Timeout
		client.CheckRedirect = httpClient.CheckRedirect
		if shared, ok := httpClient.Transport.(*http.Transport); ok {
			client.Transport = newFingerprintTransport(shared)
		}
	}
	return client, true
}

// dorkEntry wraps one engine into a sourceEntry: the prepare hook runs
// once before the dork walk, and the walk carries the engine's own
// fetch.
func dorkEntry(engine dorkEngine, fetch pageFetch, target string, opts DorkOptions) sourceEntry {
	return sourceEntry{
		name:    engine.name,
		timeout: time.Duration(opts.TimeoutSeconds) * time.Second,
		run: func(ctx context.Context) ([]string, int, error) {
			if engine.prepare != nil {
				if err := engine.prepare(ctx, fetch); err != nil {
					return nil, 0, fmt.Errorf("preparing %s: %w", engine.name, err)
				}
			}
			return runDorkSource(ctx, fetch, engine, target, opts)
		},
	}
}

// selectDorkEngines filters the registered engines against the config
// list.
func selectDorkEngines(opts DorkOptions) []dorkEngine {
	all := []dorkEngine{
		ddgEngine(opts.PaceDDG),
		bingEngine(opts.PaceBing),
		mojeekEngine(opts.PaceMojeek),
		yandexEngine(opts.PaceYandex),
	}
	if opts.Engines == nil {
		return all
	}
	engines := make([]dorkEngine, 0, len(all))
	for _, engine := range all {
		if slices.Contains(opts.Engines, engine.name) {
			engines = append(engines, engine)
		}
	}
	return engines
}

// dorkEngineEntries filters the registered engines against the config
// list and wraps each into a sourceEntry carrying the shared fetch.
// The seam keeps the entry wiring testable with a stub fetch.
func dorkEngineEntries(fetch pageFetch, target string, opts DorkOptions) []sourceEntry {
	out := make([]sourceEntry, 0, len(selectDorkEngines(opts)))
	for _, engine := range selectDorkEngines(opts) {
		out = append(out, dorkEntry(engine, fetch, target, opts))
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
		budget := opts.MaxRequests - requests
		got, _, spent, dorkNotes := walkDork(
			ctx, fetch, bucket, engine, rendered, target, opts, budget, dorkRetryBackoff)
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
// with partial results. budget is the hard request ceiling this walk
// may spend; the retry counts against it.
func walkDork(
	ctx context.Context, fetch pageFetch, bucket *pacer, engine dorkEngine,
	dork, target string, opts DorkOptions, budget int,
	retryBackoff time.Duration,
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
		if blocked, _ := blockReason(engine, status, body); blocked {
			if spent+1 >= budget {
				// The retry costs a request too; a ceiling hit ends the
				// walk before the retry, keeping the pages harvested.
				break
			}
			if err := waitOut(ctx, retryBackoff); err != nil {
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
			if blocked, reason := blockReason(engine, status, body); blocked {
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
// the signal. The engine's own policy decides the status mapping: the
// POST-shaped anomaly engines answer 202, the GET engines answer
// 403/429 when rate-limited; any engine may serve a captcha under 200.
func blockReason(engine dorkEngine, status int, body []byte) (bool, string) {
	switch {
	case engine.blocksOn202 && status == http.StatusAccepted:
		return true, "anomaly page"
	case !engine.blocksOn202 &&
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
