package scout

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

// stubPageFetch answers from a scripted map of responses. Each entry
// is consumed in order per URL prefix, so pagination tests can hand
// out different pages for the same endpoint.
type stubPageFetch struct {
	responses map[string][]stubResponse
	requests  []stubRequest
}

type stubResponse struct {
	status int
	body   string
	err    error
}

type stubRequest struct {
	method  string
	rawURL  string
	form    url.Values
	headers map[string]string
}

func (s *stubPageFetch) fetch(
	_ context.Context, method, rawURL string, form url.Values, extra map[string]string,
) (int, []byte, error) {
	s.requests = append(s.requests, stubRequest{method: method, rawURL: rawURL, form: form, headers: extra})
	prefix := rawURL
	if idx := strings.IndexAny(prefix, "?"); idx >= 0 {
		prefix = prefix[:idx]
	}
	prefix = strings.TrimSuffix(prefix, "/")
	queue := s.responses[prefix]
	if len(queue) == 0 {
		return http.StatusOK, nil, nil
	}
	response := queue[0]
	s.responses[prefix] = queue[1:]
	return response.status, []byte(response.body), response.err
}

func newStubFetch(responses map[string][]stubResponse) *stubPageFetch {
	return &stubPageFetch{responses: responses}
}

func defaultDorkOptions() DorkOptions {
	return DorkOptions{
		TimeoutSeconds: 30,
		PaceDDG:        4,
		PaceBing:       15,
		PaceMojeek:     10,
		PaceYandex:     15,
		MaxPages:       5,
		MaxRequests:    30,
		Dorks:          []string{"site:{domain} -site:www.{domain}"},
	}
}

func collectHostnames(found map[string]struct{}) []string {
	out := make([]string, 0, len(found))
	for hostname := range found {
		out = append(out, hostname)
	}
	return out
}

func TestDorkHostnamesExtractsAndFilters(t *testing.T) {
	body := []byte(`
		visit https://Docs.Example.COM/page and docs.example.com.
		wrapped uddg=https%3A%2F%2Fstaging.example.com%2Flogin
		other https://sub.example.com.evil.io and https://example.org
	`)
	found := dorkHostnames(body, "example.com")
	got := strings.Join(collectHostnames(found), ",")
	for _, want := range []string{"docs.example.com", "staging.example.com"} {
		if !strings.Contains(got, want) {
			t.Fatalf("dorkHostnames missing %q, got %q", want, got)
		}
	}
	// The longer unrelated host is dropped whole: extracting its
	// target-suffixed prefix would record a host we do not own.
	if strings.Contains(got, "example.org") || strings.Contains(got, "evil.io") || strings.Contains(got, "2f") {
		t.Fatalf("dorkHostnames leaked out-of-scope or encoded junk: %q", got)
	}
}

func TestWalkDorkBingPaginatesByOffset(t *testing.T) {
	stub := newStubFetch(map[string][]stubResponse{
		"https://www.bing.com/search": {
			{status: 200, body: `<a href="https://a.example.com">`},
			{status: 200, body: `<a href="https://b.example.com">`},
			{status: 200, body: `<html>nothing here</html>`},
		},
	})
	engine := bingEngine(4)
	opts := defaultDorkOptions()
	hostnames, pages, spent, notes := walkDork(context.Background(), stub.fetch, newPacer(0.001),
		engine, "site:example.com", "example.com", opts, opts.MaxRequests, dorkRetryBackoff)
	if len(hostnames) != 2 {
		t.Fatalf("expected 2 hostnames, got %v", collectHostnames(hostnames))
	}
	if pages != 3 || spent != 3 {
		t.Fatalf("pages=%d spent=%d, want 3/3 (empty page ends the walk)", pages, spent)
	}
	if len(notes) != 0 {
		t.Fatalf("unexpected notes: %v", notes)
	}
	first, second := stub.requests[0].rawURL, stub.requests[1].rawURL
	if !strings.Contains(first, "first=1") || !strings.Contains(second, "first=21") {
		t.Fatalf("offset did not advance: %q then %q", first, second)
	}
}

func TestWalkDorkDDGPostsFormTokens(t *testing.T) {
	pageOne := `<input type="hidden" name="s" value="20">` +
		`<input type="hidden" name="dc" value="20">` +
		`<input type="hidden" name="vqd" value="4-123">` +
		`<a href="https://docs.example.com">`
	stub := newStubFetch(map[string][]stubResponse{
		"https://html.duckduckgo.com/html": {
			{status: 200, body: pageOne},
			{status: 200, body: `<html>no results</html>`},
		},
	})
	engine := ddgEngine(4)
	opts := defaultDorkOptions()
	hostnames, pages, _, notes := walkDork(context.Background(), stub.fetch, newPacer(0.001),
		engine, "site:example.com", "example.com", opts, opts.MaxRequests, dorkRetryBackoff)
	if len(hostnames) != 1 || pages != 2 {
		t.Fatalf("hostnames=%v pages=%d, want docs.example.com across 2 pages",
			collectHostnames(hostnames), pages)
	}
	if len(notes) != 0 {
		t.Fatalf("unexpected notes: %v", notes)
	}
	post := stub.requests[1]
	if post.method != http.MethodPost {
		t.Fatalf("page 2 used %s, want POST", post.method)
	}
	if post.form.Get("vqd") != "4-123" || post.form.Get("s") != "20" || post.form.Get("q") != "site:example.com" {
		t.Fatalf("POST form lost tokens: %v", post.form)
	}
}

func TestWalkDorkDDGStopsWithoutTokens(t *testing.T) {
	// Paginating without vqd is the conclusive bot signal DDG keys
	// on; the walk stops at the first tokenless page instead of
	// burning IP reputation.
	stub := newStubFetch(map[string][]stubResponse{
		"https://html.duckduckgo.com/html": {
			{status: 200, body: `<a href="https://docs.example.com">`},
			{status: 200, body: `<html>no results</html>`},
		},
	})
	engine := ddgEngine(4)
	opts := defaultDorkOptions()
	opts.MaxPages = 3
	hostnames, pages, spent, notes := walkDork(context.Background(), stub.fetch, newPacer(0.001),
		engine, "site:example.com", "example.com", opts, opts.MaxRequests, dorkRetryBackoff)
	if len(hostnames) != 1 || pages != 1 || spent != 1 {
		t.Fatalf("hostnames=%v pages=%d spent=%d, want the walk to stop after the tokenless page 1",
			collectHostnames(hostnames), pages, spent)
	}
	if len(notes) != 1 || !strings.Contains(notes[0], "no form tokens") {
		t.Fatalf("expected the no-form-tokens note, got %v", notes)
	}
}

func TestWalkDorkDDGPostsEngineHeaders(t *testing.T) {
	stub := newStubFetch(map[string][]stubResponse{
		"https://html.duckduckgo.com/html": {
			{status: 200, body: `<a href="https://docs.example.com">`},
		},
	})
	engine := ddgEngine(4)
	opts := defaultDorkOptions()
	opts.MaxPages = 1
	_, _, _, notes := walkDork(context.Background(), stub.fetch, newPacer(0.001),
		engine, "site:example.com", "example.com", opts, opts.MaxRequests, dorkRetryBackoff)
	if len(notes) != 0 {
		t.Fatalf("unexpected notes: %v", notes)
	}
	request := stub.requests[0]
	if request.method != http.MethodPost {
		t.Fatalf("page 1 used %s, want POST", request.method)
	}
	if request.form.Get("q") != "site:example.com" || request.form.Get("b") != "" || request.form.Get("kl") != "us-en" {
		t.Fatalf("page 1 payload not the minimal ddgs shape: %v", request.form)
	}
	if request.headers["Referer"] != "https://html.duckduckgo.com/" || request.headers["Sec-Fetch-User"] != "?1" {
		t.Fatalf("engine headers missing: %v", request.headers)
	}
}

func TestWalkDorkRetriesBlockedPageOnce(t *testing.T) {
	dorkRetryBackoff = time.Millisecond
	stub := newStubFetch(map[string][]stubResponse{
		"https://www.bing.com/search": {
			{status: http.StatusForbidden},
			{status: 200, body: `<a href="https://b.example.com">`},
		},
	})
	engine := bingEngine(15)
	opts := defaultDorkOptions()
	opts.MaxPages = 1
	hostnames, pages, spent, notes := walkDork(context.Background(), stub.fetch, newPacer(0.001),
		engine, "site:example.com", "example.com", opts, opts.MaxRequests, dorkRetryBackoff)
	if len(hostnames) != 1 || pages != 1 || spent != 2 {
		t.Fatalf("hostnames=%v pages=%d spent=%d, want retry to succeed once",
			collectHostnames(hostnames), pages, spent)
	}
	if len(notes) != 0 {
		t.Fatalf("unexpected notes: %v", notes)
	}
}

func TestWalkDorkStopsAfterSecondBlock(t *testing.T) {
	dorkRetryBackoff = time.Millisecond
	stub := newStubFetch(map[string][]stubResponse{
		"https://html.duckduckgo.com/html": {
			{status: http.StatusAccepted},
			{status: http.StatusAccepted},
		},
	})
	engine := ddgEngine(4)
	opts := defaultDorkOptions()
	opts.MaxPages = 2
	_, pages, spent, notes := walkDork(context.Background(), stub.fetch, newPacer(0.001),
		engine, "site:example.com", "example.com", opts, opts.MaxRequests+1, dorkRetryBackoff)
	if pages != 0 || spent != 2 {
		t.Fatalf("pages=%d spent=%d, want two requests and nothing kept", pages, spent)
	}
	if len(notes) != 1 || !strings.Contains(notes[0], "after retry") ||
		!strings.Contains(notes[0], "anomaly page") {
		t.Fatalf("expected the block-after-retry note, got %v", notes)
	}
}

func TestWalkDorkCaptchaUnder200IsABlock(t *testing.T) {
	dorkRetryBackoff = time.Millisecond
	stub := newStubFetch(map[string][]stubResponse{
		"https://www.bing.com/search": {
			{status: 200, body: `<div>please complete the CAPTCHA to continue</div>`},
			{status: 200, body: `<div>please complete the CAPTCHA to continue</div>`},
		},
	})
	engine := bingEngine(15)
	opts := defaultDorkOptions()
	opts.MaxPages = 1
	_, _, _, notes := walkDork(context.Background(), stub.fetch, newPacer(0.001),
		engine, "site:example.com", "example.com", opts, opts.MaxRequests, dorkRetryBackoff)
	if len(notes) != 1 || !strings.Contains(notes[0], "captcha page") {
		t.Fatalf("expected the captcha-page block note, got %v", notes)
	}
}

func TestWalkDorkTransportErrorKeepsPartialResults(t *testing.T) {
	stub := newStubFetch(map[string][]stubResponse{
		"https://www.bing.com/search": {
			{status: 200, body: `<a href="https://a.example.com">`},
			{err: errors.New("connection reset")},
		},
	})
	engine := bingEngine(15)
	opts := defaultDorkOptions()
	opts.MaxPages = 3
	hostnames, pages, _, notes := walkDork(context.Background(), stub.fetch, newPacer(0.001),
		engine, "site:example.com", "example.com", opts, opts.MaxRequests, dorkRetryBackoff)
	if len(hostnames) != 1 || pages != 1 {
		t.Fatalf("partial harvest lost: hostnames=%v pages=%d", collectHostnames(hostnames), pages)
	}
	if len(notes) != 1 || !strings.Contains(notes[0], "connection reset") {
		t.Fatalf("expected the transport note, got %v", notes)
	}
}

func TestRunDorkSourceMergesDorksAndHonorsCeiling(t *testing.T) {
	stub := newStubFetch(map[string][]stubResponse{
		"https://www.bing.com/search": {
			{status: 200, body: `<a href="https://a.example.com">`},
			{status: 200, body: `<a href="https://b.example.com">`},
		},
	})
	engine := bingEngine(0.001)
	opts := defaultDorkOptions()
	opts.Dorks = []string{"site:{domain}", "site:staging.{domain}"}
	hostnames, count, err := runDorkSource(context.Background(), stub.fetch, engine, "example.com", opts)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(hostnames) != 2 {
		t.Fatalf("expected both dorks merged, got %v", hostnames)
	}
	if count != 0 {
		t.Fatalf("issuance count is cert-source-only, got %d", count)
	}
	for _, request := range stub.requests {
		if !strings.Contains(request.rawURL, "example.com") {
			t.Fatalf("dork template rendered without the target: %q", request.rawURL)
		}
	}
}

func TestRunDorkSourceCeilingTruncatesSilently(t *testing.T) {
	stub := newStubFetch(map[string][]stubResponse{
		"https://www.bing.com/search": {
			{status: 200, body: `<a href="https://a.example.com">`},
			{status: 200, body: `<a href="https://b.example.com">`},
			{status: 200, body: `<a href="https://c.example.com">`},
		},
	})
	engine := bingEngine(0.001)
	opts := defaultDorkOptions()
	opts.Dorks = []string{"site:{domain}", "site:staging.{domain}"}
	opts.MaxRequests = 1
	_, _, err := runDorkSource(context.Background(), stub.fetch, engine, "example.com", opts)
	if err != nil {
		t.Fatalf("ceiling hit must stay silent, got %v", err)
	}
	if len(stub.requests) != 1 {
		t.Fatalf("ceiling did not bound requests: %d", len(stub.requests))
	}
}

func TestDorkFetchersDisabledWithoutDorks(t *testing.T) {
	if got := dorkFetchers(nil, "example.com", DorkOptions{}); got != nil {
		t.Fatalf("empty dork list must disable the sources, got %d entries", len(got))
	}
}

func TestDorkFetchersRegisterAllEngines(t *testing.T) {
	opts := defaultDorkOptions()
	entries := dorkFetchers(nil, "example.com", opts)
	want := map[string]time.Duration{
		"duckduckgo": 30 * time.Second,
		"bing":       30 * time.Second,
		"mojeek":     30 * time.Second,
		"yandex":     30 * time.Second,
	}
	if len(entries) != len(want) {
		t.Fatalf("expected %d dork sources, got %d", len(want), len(entries))
	}
	for _, entry := range entries {
		timeout, ok := want[entry.name]
		if !ok {
			t.Fatalf("unexpected source %q", entry.name)
		}
		if entry.timeout != timeout {
			t.Fatalf("source %q carries timeout %v, want %v", entry.name, entry.timeout, timeout)
		}
	}
}

func TestDorkFetchersEngineFilter(t *testing.T) {
	opts := defaultDorkOptions()
	opts.Engines = []string{"bing"}
	entries := dorkFetchers(nil, "example.com", opts)
	if len(entries) != 1 || entries[0].name != "bing" {
		t.Fatalf("engine filter failed: %v", entries)
	}
	opts.Engines = []string{"duckduckgo", "mojeek"}
	entries = dorkFetchers(nil, "example.com", opts)
	if len(entries) != 2 {
		t.Fatalf("engine filter failed: %v", entries)
	}
	opts.Engines = nil
	entries = dorkFetchers(nil, "example.com", opts)
	if len(entries) != 4 {
		t.Fatalf("nil filter must run all engines: %v", entries)
	}
}

func TestWalkDorkMojeekPaginatesByOffset(t *testing.T) {
	stub := newStubFetch(map[string][]stubResponse{
		"https://www.mojeek.com/search": {
			{status: 200, body: `<a href="https://a.example.com">`},
			{status: 200, body: `<html>nothing here</html>`},
		},
	})
	engine := mojeekEngine(0.001)
	opts := defaultDorkOptions()
	hostnames, pages, spent, notes := walkDork(context.Background(), stub.fetch, newPacer(0.001),
		engine, "site:example.com", "example.com", opts, opts.MaxRequests, dorkRetryBackoff)
	if len(hostnames) != 1 || pages != 2 || spent != 2 {
		t.Fatalf("hostnames=%v pages=%d spent=%d", collectHostnames(hostnames), pages, spent)
	}
	if len(notes) != 0 {
		t.Fatalf("unexpected notes: %v", notes)
	}
	if want := fmt.Sprintf("&s=%d", mojeekResultsPerPage); !strings.Contains(stub.requests[1].rawURL, want) {
		t.Fatalf("mojeek offset did not advance: %q, want suffix %q", stub.requests[1].rawURL, want)
	}
}

func TestSolveAltchaGrindsProofOfWork(t *testing.T) {
	// Build a challenge the solver can actually close: derive the key
	// for counter 3, then hand the solver the keyPrefix of that key.
	const counter = 3
	nonce := "aabbccdd"
	salt := "11223344"
	secret, err := hex.DecodeString(nonce)
	if err != nil {
		t.Fatal(err)
	}
	secret = append(secret, 0, 0, 0, counter)
	saltBytes, _ := hex.DecodeString(salt)
	key := pbkdf2Sha256(secret, saltBytes, 10, 32)
	challenge := &altchaChallenge{
		Algorithm: "PBKDF2/SHA-256",
		Salt:      salt,
		Nonce:     nonce,
		Cost:      10,
		KeyLength: 32,
		KeyPrefix: hex.EncodeToString(key[:4]),
		// The bound must be explicit: a maxnumber below one is a
		// degenerate challenge with an empty answer space, not a
		// license to grind the hard cap (live-target case).
		MaxNumber: 1000,
	}
	derived, gotCounter, solved := solveAltcha(challenge)
	if !solved {
		t.Fatal("solver failed on a solvable challenge")
	}
	if gotCounter != counter || derived != hex.EncodeToString(key) {
		t.Fatalf("solver ground to counter %d with key %q; want %d/%q",
			gotCounter, derived, counter, hex.EncodeToString(key))
	}
}

func TestSolveAltchaRejectsUnknownAlgorithm(t *testing.T) {
	challenge := &altchaChallenge{
		Algorithm: "PBKDF2/SHA-512",
		Salt:      "11223344",
		Nonce:     "aabbccdd",
		Cost:      10,
		KeyLength: 32,
		KeyPrefix: "0000",
	}
	if _, _, solved := solveAltcha(challenge); solved {
		t.Fatal("solver accepted an unimplemented algorithm")
	}
}

func TestSolveAltchaGivesUpOnHardPrefix(t *testing.T) {
	challenge := &altchaChallenge{
		Algorithm: "PBKDF2/SHA-256",
		Salt:      "11223344",
		Nonce:     "aabbccdd",
		Cost:      10,
		KeyLength: 32,
		KeyPrefix: "ffffffffffff",
	}
	if _, _, solved := solveAltcha(challenge); solved {
		t.Fatal("solver claimed to solve an unsolvable prefix")
	}
}

func TestPrepareMojeekSolvesCaptcha(t *testing.T) {
	// Wire the stub so the challenge endpoint hands out a solvable
	// ALTCHA and verify succeeds; the prepare hook must GET challenge,
	// POST verify, in that order.
	const counter = 2
	nonce := "aabbccdd"
	salt := "11223344"
	secret, _ := hex.DecodeString(nonce)
	secret = append(secret, 0, 0, 0, counter)
	saltBytes, _ := hex.DecodeString(salt)
	key := pbkdf2Sha256(secret, saltBytes, 10, 32)
	challenge := fmt.Sprintf(
		`{"algorithm":"PBKDF2/SHA-256","salt":%q,"nonce":%q,"cost":10,`+
			`"keyLength":32,"keyPrefix":%q,"maxnumber":1000,"signature":"sig",`+
			`"challenge":"chal"}`, salt, nonce, hex.EncodeToString(key[:4]))
	stub := newStubFetch(map[string][]stubResponse{
		"https://www.mojeek.com/captcha/challenge": {{status: 200, body: challenge}},
		"https://www.mojeek.com/captcha/verify":    {{status: 200, body: `ok`}},
	})
	if err := prepareMojeek(context.Background(), stub.fetch); err != nil {
		t.Fatalf("prepare failed: %v", err)
	}
	if len(stub.requests) != 2 {
		t.Fatalf("expected challenge+verify requests, got %d", len(stub.requests))
	}
	if !strings.Contains(stub.requests[0].rawURL, "captcha/challenge") ||
		!strings.Contains(stub.requests[1].rawURL, "captcha/verify") {
		t.Fatalf("prepare called wrong endpoints: %q then %q",
			stub.requests[0].rawURL, stub.requests[1].rawURL)
	}
	verify := stub.requests[1]
	if verify.method != http.MethodPost || verify.form.Get("altcha") == "" {
		t.Fatalf("verify request not the multipart-shape POST: %v", verify.form)
	}
	// The encoded solution must decode back to the expected shape.
	payload, err := base64.StdEncoding.DecodeString(verify.form.Get("altcha"))
	if err != nil {
		t.Fatalf("solution not base64: %v", err)
	}
	var decoded struct {
		Solution struct {
			Counter    int    `json:"counter"`
			DerivedKey string `json:"derivedKey"`
		} `json:"solution"`
	}
	if err := json.Unmarshal(payload, &decoded); err != nil {
		t.Fatalf("solution not JSON: %v", err)
	}
	if decoded.Solution.Counter != counter {
		t.Fatalf("solution counter = %d, want %d", decoded.Solution.Counter, counter)
	}
}

func TestSolveAltchaHonorsChallengeMaxNumber(t *testing.T) {
	// A challenge whose maxnumber sits below the hard cap bounds the
	// grind at maxnumber: the loop runs [0, maxnumber), so the
	// counter-3 answer needs maxnumber 4 to solve and stays hidden
	// behind maxnumber 3.
	const counter = 3
	nonce := "aabbccdd"
	salt := "11223344"
	secret, _ := hex.DecodeString(nonce)
	secret = append(secret, 0, 0, 0, counter)
	saltBytes, _ := hex.DecodeString(salt)
	key := pbkdf2Sha256(secret, saltBytes, 10, 32)
	challenge := &altchaChallenge{
		Algorithm: "PBKDF2/SHA-256",
		Salt:      salt,
		Nonce:     nonce,
		Cost:      10,
		KeyLength: 32,
		KeyPrefix: hex.EncodeToString(key[:4]),
		MaxNumber: 4,
	}
	if _, got, solved := solveAltcha(challenge); !solved || got != counter {
		t.Fatalf("solver ignored the challenge maxnumber: solved=%v counter=%d", solved, got)
	}
	// The same prefix at maxnumber 3 must not solve: the bound cuts
	// the grind before the answer.
	challenge.MaxNumber = 3
	if _, _, solved := solveAltcha(challenge); solved {
		t.Fatal("solver ground past the challenge maxnumber")
	}
	// A maxnumber above the hard cap clamps to the cap: an
	// unsolvable-within-the-cap prefix stays unsolved.
	challenge.MaxNumber = altchaMaxCounter * 2
	challenge.KeyPrefix = "ffffffffffff"
	if _, _, solved := solveAltcha(challenge); solved {
		t.Fatal("solver ground past the hard cap")
	}
}

func TestPrepareMojeekRejectsDegenerateChallenge(t *testing.T) {
	// Live-target case: the challenge endpoint served maxnumber 0.
	// The ALTCHA answer space is [0, maxnumber), so the challenge
	// carries no valid answer; prepareMojeek must refuse it as
	// invalid instead of grinding the hard cap and reporting a
	// solver-bound failure against a bound of zero.
	const degenerate = `{"algorithm":"PBKDF2/SHA-256","salt":"11223344",` +
		`"nonce":"aabbccdd","cost":10,"keyLength":32,"keyPrefix":"aabb",` +
		`"maxnumber":0,"signature":"sig","challenge":"chal"}`
	stub := newStubFetch(map[string][]stubResponse{
		"https://www.mojeek.com/captcha/challenge": {{status: 200, body: degenerate}},
	})
	err := prepareMojeek(context.Background(), stub.fetch)
	if err == nil {
		t.Fatal("prepare accepted a degenerate challenge")
	}
	if !strings.Contains(err.Error(), "invalid altcha challenge") {
		t.Fatalf("error mislabels the degenerate challenge: %v", err)
	}
	if len(stub.requests) != 1 {
		t.Fatalf("degenerate challenge must not reach verify: %d requests", len(stub.requests))
	}
	// The solver itself leaves the grind range empty on the same
	// shape, so a direct caller cannot grind it either.
	solverChallenge := &altchaChallenge{
		Algorithm: "PBKDF2/SHA-256",
		Salt:      "11223344",
		Nonce:     "aabbccdd",
		Cost:      10,
		KeyLength: 32,
		KeyPrefix: "aabb",
		MaxNumber: 0,
	}
	if _, _, solved := solveAltcha(solverChallenge); solved {
		t.Fatal("solver ground a degenerate maxnumber")
	}
}

func TestWalkDorkMojeekRunsPrepareBeforeWalk(t *testing.T) {
	// The full source-entry path: prepare (captcha) then walk. The
	// stub answers challenge, verify, and the two search pages.
	const counter = 1
	secret, _ := hex.DecodeString("aabbccdd")
	secret = append(secret, 0, 0, 0, counter)
	saltBytes, _ := hex.DecodeString("11223344")
	key := pbkdf2Sha256(secret, saltBytes, 10, 32)
	challenge := fmt.Sprintf(
		`{"algorithm":"PBKDF2/SHA-256","salt":"11223344","nonce":"aabbccdd",`+
			`"cost":10,"keyLength":32,"keyPrefix":%q,"maxnumber":1000,`+
			`"signature":"sig","challenge":"chal"}`, hex.EncodeToString(key[:4]))
	stub := newStubFetch(map[string][]stubResponse{
		"https://www.mojeek.com/captcha/challenge": {{status: 200, body: challenge}},
		"https://www.mojeek.com/captcha/verify":    {{status: 200, body: `ok`}},
		"https://www.mojeek.com/search": {
			{status: 200, body: `<a href="https://a.example.com">`},
		},
	})
	opts := defaultDorkOptions()
	opts.Engines = []string{"mojeek"}
	entries := dorkEngineEntries(stub.fetch, "example.com", opts)
	if len(entries) != 1 {
		t.Fatalf("expected 1 source entry, got %d", len(entries))
	}
	hostnames, _, err := entries[0].run(context.Background())
	if err != nil {
		t.Fatalf("source run failed: %v", err)
	}
	if len(hostnames) != 1 {
		t.Fatalf("expected harvested hostname, got %v", hostnames)
	}
	if !strings.Contains(stub.requests[0].rawURL, "captcha/challenge") {
		t.Fatalf("prepare did not run first: %q", stub.requests[0].rawURL)
	}
}

func TestWalkDorkYandexPinsSearchIDAcrossPages(t *testing.T) {
	stub := newStubFetch(map[string][]stubResponse{
		"https://yandex.com/search/site": {
			{status: 200, body: `<a href="https://a.example.com">`},
			{status: 200, body: `<html>nothing here</html>`},
		},
	})
	engine := yandexEngine(0.001)
	opts := defaultDorkOptions()
	hostnames, pages, spent, notes := walkDork(context.Background(), stub.fetch, newPacer(0.001),
		engine, "site:example.com", "example.com", opts, opts.MaxRequests, dorkRetryBackoff)
	if len(hostnames) != 1 || pages != 2 || spent != 2 {
		t.Fatalf("hostnames=%v pages=%d spent=%d", collectHostnames(hostnames), pages, spent)
	}
	if len(notes) != 0 {
		t.Fatalf("unexpected notes: %v", notes)
	}
	first, second := stub.requests[0].rawURL, stub.requests[1].rawURL
	firstID := searchIDParam(first)
	secondID := searchIDParam(second)
	if firstID == "" || firstID != secondID {
		t.Fatalf("searchid moved between pages: %q then %q", firstID, secondID)
	}
	if !strings.Contains(second, "p=1") {
		t.Fatalf("yandex page offset did not advance: %q", second)
	}
}

// searchIDParam extracts the searchid query value from a yandex URL.
func searchIDParam(rawURL string) string {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	return parsed.Query().Get("searchid")
}

func TestFormTokensReadsAnyAttributeOrder(t *testing.T) {
	body := []byte(`<input value="4-abc" type="hidden" name="vqd">` +
		`<input type="hidden" name="s" value="50">`)
	form := formTokens(body)
	if form.Get("vqd") != "4-abc" || form.Get("s") != "50" {
		t.Fatalf("form tokens lost: %v", form)
	}
}

func TestBlockReasonMatchesEngineSignals(t *testing.T) {
	tests := []struct {
		name    string
		engine  func() dorkEngine
		status  int
		body    string
		blocked bool
		reason  string
	}{
		{"ddg anomaly 202", func() dorkEngine { return ddgEngine(0) }, http.StatusAccepted, "", true, "anomaly page"},
		{"bing 403", func() dorkEngine { return bingEngine(0) }, http.StatusForbidden, "", true, "http 403"},
		{"bing 429", func() dorkEngine { return bingEngine(0) }, http.StatusTooManyRequests, "", true, "http 429"},
		{"ddg 403 transport-shaped", func() dorkEngine { return ddgEngine(0) }, http.StatusForbidden, "", false, ""},
		{
			"captcha under 200", func() dorkEngine { return bingEngine(0) },
			http.StatusOK, "solve the CAPTCHA", true, "captcha page",
		},
		{
			"plain 200", func() dorkEngine { return bingEngine(0) },
			http.StatusOK, "<html>results</html>", false, "",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			blocked, reason := blockReason(test.engine(), test.status, []byte(test.body))
			if blocked != test.blocked || (blocked && reason != test.reason) {
				t.Fatalf("blockReason(%q, %d) = %v, %q; want %v, %q",
					test.name, test.status, blocked, reason, test.blocked, test.reason)
			}
		})
	}
}

func TestPacerSpacesRequests(t *testing.T) {
	bucket := newPacer(0.05)
	started := time.Now()
	_ = bucket.bucket.Wait(context.Background())
	_ = bucket.bucket.Wait(context.Background())
	if elapsed := time.Since(started); elapsed < 40*time.Millisecond {
		t.Fatalf("two paced requests completed in %v, pacer did not space them", elapsed)
	}
}
