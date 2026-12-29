package discovery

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

	"github.com/forria64/sever/internal/fetch"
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
		res, err := fetch.DoRaw(httpClient, req, dorkBodyCap)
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
// authenticates the search requests. Mojeek serves ALTCHA v3, which
// wraps the parameters and signs them; a stale or missing token gets
// a captcha page under 200 that blockReason catches.

const (
	// mojeekBaseURL is the site root for search, captcha, and cookie
	// scoping.
	mojeekBaseURL = "https://www.mojeek.com"

	// altchaMaxCounter bounds the proof-of-work counter search. The
	// v3 challenge carries no maxnumber, so the search runs from zero
	// to this hard cap; altchaMaxWork bounds the total HMAC iterations
	// across the whole search so a high-cost challenge cannot grind a
	// crawl worker for minutes.
	altchaMaxCounter = 10000
	altchaMaxWork    = 40_000_000

	// altchaMaxCost and altchaMaxKeyLength bound the PBKDF2 grind's
	// per-candidate cost: Cost is the HMAC iteration count and
	// KeyLength the output size, both challenge-supplied, so a hostile
	// endpoint inflating either defeats the counter cap's protection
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
	if err := validateAltchaChallenge(challenge); err != nil {
		return err
	}
	derivedKey, counter, ok := solveAltcha(ctx, challenge)
	if !ok {
		if err := ctx.Err(); err != nil {
			return err
		}
		return fmt.Errorf(
			"altcha proof-of-work exceeded the solver bound (cost %d, keyPrefix %d hex chars)",
			challenge.Parameters.Cost, len(challenge.Parameters.KeyPrefix))
	}
	if err := verifyAltcha(ctx, fetch, challenge, derivedKey, counter); err != nil {
		return err
	}
	return nil
}

// altchaChallenge mirrors the ALTCHA v3 JSON the challenge endpoint
// serves: the signed parameters wrapper plus its signature. The raw
// body is kept so the verify payload returns the challenge unchanged.
type altchaChallenge struct {
	Parameters altchaParameters `json:"parameters"`
	Signature  string           `json:"signature"`
	raw        json.RawMessage
}

// altchaParameters is the signed challenge parameter block. The
// algorithm field reads like "PBKDF2/SHA-256"; only the hash part is
// consumed, and unsupported algorithms fail the solve.
type altchaParameters struct {
	Algorithm    string `json:"algorithm"`
	Salt         string `json:"salt"`
	Nonce        string `json:"nonce"`
	Cost         int    `json:"cost"`
	KeyLength    int    `json:"keyLength"`
	KeyPrefix    string `json:"keyPrefix"`
	KeySignature string `json:"keySignature,omitempty"`
	ExpiresAt    int64  `json:"expiresAt,omitempty"`
}

// validateAltchaChallenge rejects a structurally invalid challenge
// before any grind starts.
func validateAltchaChallenge(challenge *altchaChallenge) error {
	parameters := challenge.Parameters
	if parameters.Algorithm == "" || parameters.Salt == "" ||
		parameters.Nonce == "" || parameters.KeyPrefix == "" {
		return fmt.Errorf("invalid altcha challenge (missing parameters)")
	}
	if parameters.Cost < 1 || parameters.Cost > altchaMaxCost {
		return fmt.Errorf("invalid altcha challenge (cost %d)", parameters.Cost)
	}
	if parameters.KeyLength < 1 || parameters.KeyLength > altchaMaxKeyLength {
		return fmt.Errorf("invalid altcha challenge (keyLength %d)", parameters.KeyLength)
	}
	hexFields := []struct {
		name  string
		value string
	}{
		{name: "nonce", value: parameters.Nonce},
		{name: "salt", value: parameters.Salt},
		{name: "keyPrefix", value: parameters.KeyPrefix},
	}
	for _, field := range hexFields {
		if _, err := hex.DecodeString(field.value); err != nil {
			return fmt.Errorf("invalid altcha challenge (%s not hex)", field.name)
		}
	}
	return nil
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
	challenge.raw = append(json.RawMessage(nil), body...)
	return &challenge, nil
}

// altchaCounterLimit bounds the counter search for one challenge: the
// smaller of the hard counter cap and the work cap divided by cost.
func altchaCounterLimit(cost int) int {
	if cost < 1 {
		return 0
	}
	return min(altchaMaxCounter, altchaMaxWork/cost)
}

// solveAltcha grinds the PBKDF2 derivation until the derived key
// starts with the challenge's keyPrefix, mirroring the ALTCHA v3
// solver. The counter encodes as big-endian uint32 appended to the
// nonce. The search runs from zero to altchaCounterLimit: a prefix
// whose counter sits past the bound fails the solve. Cancellation
// stops the grind between counters.
func solveAltcha(
	ctx context.Context, challenge *altchaChallenge,
) (derivedKey string, counter int, solved bool) {
	if err := ctx.Err(); err != nil {
		return "", 0, false
	}
	parameters := challenge.Parameters
	if parameters.Cost < 1 || parameters.Cost > altchaMaxCost ||
		parameters.KeyLength < 1 || parameters.KeyLength > altchaMaxKeyLength {
		return "", 0, false
	}
	nonce, err := hex.DecodeString(parameters.Nonce)
	if err != nil {
		return "", 0, false
	}
	salt, err := hex.DecodeString(parameters.Salt)
	if err != nil {
		return "", 0, false
	}
	keyPrefix, err := hex.DecodeString(parameters.KeyPrefix)
	if err != nil {
		return "", 0, false
	}
	algorithm := strings.ToLower(strings.TrimPrefix(
		strings.ToLower(parameters.Algorithm), "pbkdf2/"))
	algorithm = strings.ReplaceAll(algorithm, "-", "")
	if algorithm != "sha256" {
		// Only PBKDF2/SHA-256 is implemented; anything else fails
		// the solve.
		return "", 0, false
	}
	for counter := range altchaCounterLimit(parameters.Cost) {
		if err := ctx.Err(); err != nil {
			return "", 0, false
		}
		secret := append(append([]byte{}, nonce...),
			byte(counter>>24), byte(counter>>16), byte(counter>>8), byte(counter&0xff))
		key := pbkdf2Sha256(secret, salt, parameters.Cost, parameters.KeyLength)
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

// altchaWireJSON returns the challenge object for the verify payload:
// the original response when fetched from the wire, otherwise the
// struct rendered in the same v3 shape.
func (c *altchaChallenge) altchaWireJSON() (json.RawMessage, error) {
	if len(c.raw) > 0 {
		return c.raw, nil
	}
	return json.Marshal(struct {
		Parameters altchaParameters `json:"parameters"`
		Signature  string           `json:"signature"`
	}{Parameters: c.Parameters, Signature: c.Signature})
}

// verifyAltcha posts the solution to the verify endpoint as the
// multipart altcha field the widget uses, in the ALTCHA v3 shape:
// the challenge object unchanged alongside the solution. The verify
// response sets the chllg cookie; the cookie jar on the dork client
// captures it, and the walk's requests carry it.
func verifyAltcha(
	ctx context.Context, fetch pageFetch, challenge *altchaChallenge, derivedKey string, counter int,
) error {
	challengeJSON, err := challenge.altchaWireJSON()
	if err != nil {
		return fmt.Errorf("challenge encode: %w", err)
	}
	solution := map[string]any{
		"challenge": challengeJSON,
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
		entry := dorkEntry(engine, fetch, target, opts)
		run := entry.run
		entry.run = func(ctx context.Context) ([]string, int, error) {
			defer engineClient.CloseIdleConnections()
			return run(ctx)
		}
		out = append(out, entry)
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
	client := &http.Client{Jar: jar, Timeout: 30 * time.Second}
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
	for i, dork := range opts.Dorks {
		if requests >= opts.MaxRequests {
			notes = append(notes, fmt.Sprintf(
				"request cap reached: %d dorks skipped on %s", len(opts.Dorks)-i, engine.name))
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
			notes = append(notes, fmt.Sprintf(
				"request cap reached on %s, %d pages kept", engine.name, pages))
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
				notes = append(notes, fmt.Sprintf(
					"request cap blocked retry on %s, %d pages kept", engine.name, pages))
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
		if status < http.StatusOK || status >= http.StatusMultipleChoices {
			notes = append(notes, fmt.Sprintf(
				"unexpected http %d from %s, %d pages kept", status, engine.name, pages))
			break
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
		if opts.MaxPages > 1 && page == opts.MaxPages {
			notes = append(notes, fmt.Sprintf(
				"page cap reached on %s, %d pages kept", engine.name, pages))
		}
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
	case status == http.StatusForbidden || status == http.StatusTooManyRequests:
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
