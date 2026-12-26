package catchall

import (
	"context"
	"errors"
	"net"
	"net/http"
	"regexp"
	"strings"
	"testing"

	"github.com/forria64/sever/internal/fetch"
	"github.com/forria64/sever/internal/signatures"
)

// stubResolver answers per configured verdicts: addresses, NXDOMAIN,
// or a transport failure.
type stubResolver struct {
	// answers maps a hostname suffix to its verdict. The empty
	// suffix is the default for unlisted names.
	answers map[string]verdict
}

type verdict int

const (
	verdictResolves verdict = iota
	verdictNXDomain
	verdictTypedNXDomain
	verdictTransport
)

// typedNXDomainError mirrors scout.ResolveError's absence contract
// without importing scout from catchall.
type typedNXDomainError struct{}

func (typedNXDomainError) Error() string { return "resolve example.com: nxdomain" }

func (typedNXDomainError) IsNXDomain() bool { return true }

func (s *stubResolver) LookupHost(_ context.Context, name string) ([]net.IPAddr, error) {
	lowered := strings.ToLower(name)
	// The empty key is the default verdict for unlisted names.
	suffix := ""
	for candidate := range s.answers {
		if candidate != "" && strings.HasSuffix(lowered, candidate) {
			suffix = candidate
			break
		}
	}
	switch s.answers[suffix] {
	case verdictNXDomain:
		return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
	case verdictTypedNXDomain:
		return nil, typedNXDomainError{}
	case verdictTransport:
		return nil, errors.New("connection refused")
	default: // verdictResolves and any unlisted suffix
		return []net.IPAddr{{IP: net.IPv4(192, 0, 2, 9)}}, nil
	}
}

// stubFetcher answers per configured response per URL prefix. The
// empty prefix is the default.
type stubFetcher struct {
	answers map[string]response
}

type response struct {
	status  int
	headers http.Header
	body    string
	err     error
}

func (s *stubFetcher) Get(_ context.Context, rawURL string) (fetch.Result, error) {
	lowered := strings.ToLower(rawURL)
	// The empty key is the default response for unmatched prefixes.
	prefix := ""
	for candidate := range s.answers {
		if candidate != "" && strings.HasPrefix(lowered, candidate) {
			prefix = candidate
			break
		}
	}
	got := s.answers[prefix]
	if got.err != nil {
		return fetch.Result{}, got.err
	}
	return fetch.Result{
		StatusCode: got.status,
		Headers:    got.headers,
		Body:       []byte(got.body),
	}, nil
}

func plainResponse(status int, body string) response {
	return response{status: status, body: body}
}

func baselineZone(t *testing.T, baseliner *Baseliner, zone string) Baseline {
	t.Helper()
	baseline, err := baseliner.BaselineZone(context.Background(), zone)
	if err != nil {
		t.Fatalf("BaselineZone: %v", err)
	}
	return baseline
}

func TestTupleExactAgreementFormsBaseline(t *testing.T) {
	// Six probes, six identical 404 pages: the baseline exists with
	// the shared tuple and every probe survives.
	fetcher := &stubFetcher{answers: map[string]response{
		"": plainResponse(404, strings.Repeat("not found ", 100)),
	}}
	baseliner := &Baseliner{
		Fetch: fetcher, Resolver: &stubResolver{answers: map[string]verdict{"": verdictResolves}},
		Probes: 6, Rate: 1000, Burst: 100,
	}
	baseline := baselineZone(t, baseliner, "example.com")
	if !baseline.Exists {
		t.Fatalf("unanimous probes must form a baseline: %+v", baseline)
	}
	if baseline.Tuple.Status != 404 {
		t.Fatalf("tuple status %d, want 404", baseline.Tuple.Status)
	}
	if baseline.ProbesMatch != 6 || baseline.ProbesWall != 0 {
		t.Fatalf("probe counts wrong: %+v", baseline)
	}
}

func TestSingleNXDomainProbeEndsZoneBeforeFetches(t *testing.T) {
	// One NXDOMAIN among the probes means no DNS wildcard: zero
	// fetches, dns reason, no baseline. Every lookup under this
	// resolver answers NXDOMAIN.
	baseliner := &Baseliner{
		Fetch: &stubFetcher{answers: map[string]response{
			"": plainResponse(404, "app"),
		}},
		Resolver: &stubResolver{answers: map[string]verdict{
			"": verdictNXDomain,
		}},
		Probes: 6, Rate: 1000, Burst: 100,
	}
	baseline := baselineZone(t, baseliner, "example.com")
	if baseline.Exists {
		t.Fatal("NXDOMAIN probes must not form a baseline")
	}
	if baseline.Reason != ReasonDNS {
		t.Fatalf("reason %q, want dns", baseline.Reason)
	}
	if baseline.ProbesTotal != 1 {
		t.Fatalf("resolve-first must stop after the first probe, sent %d", baseline.ProbesTotal)
	}
}

func TestTypedNXDomainProbeEndsZone(t *testing.T) {
	// The production resolver returns a typed absence error that is
	// not a *net.DNSError; catchall must recognize it through the
	// IsNXDomain contract and stop the zone before fetches.
	baseliner := &Baseliner{
		Fetch: &stubFetcher{answers: map[string]response{
			"": plainResponse(404, "app"),
		}},
		Resolver: &stubResolver{answers: map[string]verdict{
			"": verdictTypedNXDomain,
		}},
		Probes: 6, Rate: 1000, Burst: 100,
	}
	baseline := baselineZone(t, baseliner, "example.com")
	if baseline.Exists {
		t.Fatal("typed NXDOMAIN probes must not form a baseline")
	}
	if baseline.Reason != ReasonDNS {
		t.Fatalf("reason %q, want dns", baseline.Reason)
	}
	if baseline.ProbesTotal != 1 {
		t.Fatalf("resolve-first must stop after the first probe, sent %d", baseline.ProbesTotal)
	}
}

func TestTransportFailureIsNeverBaselineEvidence(t *testing.T) {
	// A resolver transport failure is an error verdict, not DNS
	// absence and not a wall: failure is never evidence.
	baseliner := &Baseliner{
		Fetch: &stubFetcher{answers: map[string]response{
			"": plainResponse(404, "app"),
		}},
		Resolver: &stubResolver{answers: map[string]verdict{"": verdictTransport}},
		Probes:   6, Rate: 1000, Burst: 100,
	}
	baseline := baselineZone(t, baseliner, "example.com")
	if baseline.Exists {
		t.Fatal("transport failure must not form a baseline")
	}
	if baseline.Reason != ReasonError {
		t.Fatalf("reason %q, want error", baseline.Reason)
	}
}

func TestWallDiscardedProbesFailBaseline(t *testing.T) {
	// Every probe hits the wall: the evidence pool is empty, the
	// reason is wall, and the zone stays fully crawlable.
	markers := []signatures.WallMarker{{
		Name:        "test-wall",
		StatusCodes: []int{403},
	}}
	baseliner := &Baseliner{
		Fetch: &stubFetcher{answers: map[string]response{
			"": plainResponse(403, "Just a Moment..."),
		}},
		Resolver: &stubResolver{answers: map[string]verdict{"": verdictResolves}},
		Markers:  markers, Probes: 6, Rate: 1000, Burst: 100,
	}
	baseline := baselineZone(t, baseliner, "example.com")
	if baseline.Exists {
		t.Fatal("all-wall probes must not form a baseline")
	}
	if baseline.Reason != ReasonWall {
		t.Fatalf("reason %q, want wall", baseline.Reason)
	}
	if baseline.ProbesWall != 6 {
		t.Fatalf("wall count %d, want 6", baseline.ProbesWall)
	}
}

func TestProbeDisagreementProducesNoBaseline(t *testing.T) {
	// Two alternating pages of different length: no tuple holds a
	// majority, so no baseline. The split test alternates per call
	// order - the stub keys on the probe label prefix, which is
	// random, so instead simulate with two distinct bodies served by
	// a counting fetcher.
	count := 0
	fetcher := newCountingFetcher(func() response {
		count++
		if count%2 == 0 {
			return plainResponse(404, strings.Repeat("a", 500))
		}
		return plainResponse(404, strings.Repeat("b", 600))
	})
	baseliner := &Baseliner{
		Fetch: fetcher, Resolver: &stubResolver{answers: map[string]verdict{"": verdictResolves}},
		Probes: 6, Rate: 1000, Burst: 100,
	}
	baseline := baselineZone(t, baseliner, "example.com")
	if baseline.Exists {
		t.Fatal("tied probes must not form a baseline")
	}
	if baseline.Reason != ReasonDisagree {
		t.Fatalf("reason %q, want disagree", baseline.Reason)
	}
}

func TestMajorityAmongSurvivorsSetsBaseline(t *testing.T) {
	// Four of six probes agree; two wall out. The majority of
	// survivors forms the baseline.
	markers := []signatures.WallMarker{{
		Name:        "test-wall",
		HeaderNames: []string{"X-Challenge"},
	}}
	count := 0
	fetcher := newCountingFetcher(func() response {
		count++
		if count <= 2 {
			return response{status: 403, headers: http.Header{"X-Challenge": {"1"}}, body: "challenge"}
		}
		return plainResponse(404, strings.Repeat("not found ", 100))
	})
	baseliner := &Baseliner{
		Fetch: fetcher, Resolver: &stubResolver{answers: map[string]verdict{"": verdictResolves}},
		Markers: markers, Probes: 6, Rate: 1000, Burst: 100,
	}
	baseline := baselineZone(t, baseliner, "example.com")
	if !baseline.Exists {
		t.Fatalf("majority of survivors must form a baseline: %+v", baseline)
	}
	if baseline.ProbesWall != 2 || baseline.ProbesMatch != 4 {
		t.Fatalf("probe counts wrong: %+v", baseline)
	}
}

// countingFetcher serves a fresh response per call.
type countingFetcher struct{ next func() response }

func newCountingFetcher(next func() response) *countingFetcher {
	return &countingFetcher{next: next}
}

func (c *countingFetcher) Get(_ context.Context, _ string) (fetch.Result, error) {
	got := c.next()
	return fetch.Result{StatusCode: got.status, Headers: got.headers, Body: []byte(got.body)}, nil
}

func TestReflectionAwareNormalization(t *testing.T) {
	// A page reflecting the requested host normalizes by the
	// reflection length; two pages of different raw length can carry
	// equal normalized tuples when only the reflected name differs.
	probeBody := "Cannot find randomlabel123.example.com on this server"
	hostBody := "Cannot find real.example.com on this server"
	probeTuple := computeTuple(responseView{StatusCode: 404, Body: []byte(probeBody)}, "randomlabel123.example.com")
	hostTuple := computeTuple(responseView{StatusCode: 404, Body: []byte(hostBody)}, "real.example.com")
	if !equalTuples(probeTuple, hostTuple) {
		t.Fatalf("reflected-path pages must match: %+v vs %+v", probeTuple, hostTuple)
	}
	if !probeTuple.LenIsNorm || probeTuple.Length != len(probeBody)-len("randomlabel123.example.com") {
		t.Fatalf("normalized length wrong: %+v raw %d", probeTuple, len(probeBody))
	}

	// First-label fallback: the body echoes only the subdomain label.
	labelOnly := "cannot find randomlabel123 anywhere"
	tuple := computeTuple(responseView{StatusCode: 404, Body: []byte(labelOnly)}, "randomlabel123.example.com")
	if !tuple.LenIsNorm || tuple.Length != len(labelOnly)-len("randomlabel123") {
		t.Fatalf("first-label fallback wrong: %+v", tuple)
	}

	// A body reflecting nothing keeps its raw length and never
	// matches a reflecting body.
	plain := computeTuple(responseView{StatusCode: 404, Body: []byte("plain 404 page")}, "real.example.com")
	if plain.LenIsNorm || plain.Length != len("plain 404 page") {
		t.Fatalf("non-reflecting body must keep raw length: %+v", plain)
	}
	if equalTuples(plain, hostTuple) {
		t.Fatal("reflecting and non-reflecting bodies must never match")
	}
}

// TestReflectionModeGuardsMatch pins the mixed-mode rule: a full-host
// reflection and a first-label reflection subtract different widths,
// so equal normalized values across modes are accident, not template
// evidence, and the tuples never match.
func TestReflectionModeGuardsMatch(t *testing.T) {
	host := "web.example.com"
	// Body reflecting the full host (full mode) and a body reflecting
	// only the first label (label mode), built so the normalized
	// lengths agree: the label-mode body is padded until its
	// raw-minus-label length equals the full body's raw-minus-host
	// length.
	fullBody := "Cannot find " + host + " on this server"
	// 30 chars: its raw-minus-label length equals the full body's
	// raw-minus-host length, and its word count matches.
	labelBody := "welcome to the web and explore"
	fullTuple := computeTuple(responseView{StatusCode: 404, Body: []byte(fullBody)}, host)
	labelTuple := computeTuple(responseView{StatusCode: 404, Body: []byte(labelBody)}, host)
	if fullTuple.Length != labelTuple.Length ||
		fullTuple.ReflectedMode == labelTuple.ReflectedMode {
		t.Fatalf("fixture must normalize to equal lengths across modes: %+v vs %+v", fullTuple, labelTuple)
	}
	if equalTuples(fullTuple, labelTuple) {
		t.Fatal("mixed reflection modes must never match")
	}
	sameMode := computeTuple(
		responseView{StatusCode: 404,
			Body: []byte("Cannot find other.example.org on this server")}, "other.example.org")
	if !equalTuples(fullTuple, sameMode) {
		t.Fatalf("same-mode template pages must still match: %+v vs %+v", fullTuple, sameMode)
	}
}

func TestWallMarkerSignals(t *testing.T) {
	markers := []signatures.WallMarker{{
		Name:         "test",
		StatusCodes:  []int{429},
		HeaderNames:  []string{"cf-ray"},
		HeaderValues: []string{"server: cloudflare"},
		BodyRegexes:  []*regexp.Regexp{regexp.MustCompile("Just a Moment")},
	}}
	cases := []struct {
		name   string
		result responseView
		want   bool
	}{
		{"status hit", responseView{StatusCode: 429, Headers: http.Header{}, Body: []byte("x")}, true},
		{"header name hit",
			responseView{StatusCode: 200, Headers: http.Header{"Cf-Ray": {"abc"}}, Body: []byte("x")}, true},
		{"header value hit",
			responseView{StatusCode: 200, Headers: http.Header{"Server": {"Cloudflare"}}, Body: []byte("x")}, true},
		{"header value miss", responseView{StatusCode: 200,
			Headers: http.Header{"Server": {"nginx"}}, Body: []byte("x")}, false},
		{"body regex hit",
			responseView{StatusCode: 200, Headers: http.Header{}, Body: []byte("please wait, Just a Moment")}, true},
		{"clean response", responseView{StatusCode: 200, Headers: http.Header{}, Body: []byte("hello world")}, false},
		{"wrong status", responseView{StatusCode: 500, Headers: http.Header{}, Body: []byte("error")}, false},
	}
	for _, tc := range cases {
		if got := IsWall(markers, tc.result); got != tc.want {
			t.Fatalf("%s: IsWall = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestRootPlusRandomPathMatchRule(t *testing.T) {
	// Root matches the baseline but the random path does not: the
	// path-routed app is NOT matched and stays fully crawlable. The
	// first call is the root fetch, later calls are random paths.
	baseline := Baseline{
		Exists: true,
		Tuple:  Tuple{Status: 404, Length: 16, Words: 3, Lines: 0, NormLen: 16},
	}
	calls := 0
	rootOnly := newCountingFetcher(func() response {
		calls++
		if calls == 1 {
			return plainResponse(404, "404 page missing")
		}
		return plainResponse(404, "totally different content")
	})
	baseliner := &Baseliner{
		Fetch: rootOnly, Resolver: &stubResolver{answers: map[string]verdict{"": verdictResolves}},
		Probes: 6, Rate: 1000, Burst: 100,
	}
	matched, err := baseliner.ZoneMatches(context.Background(), "example.com", baseline,
		[]string{"app.example.com"})
	if err != nil {
		t.Fatalf("ZoneMatches: %v", err)
	}
	if len(matched) != 0 {
		t.Fatalf("root-only match must not suppress: %v", matched)
	}

	// Both fetches match: the host is part of the hall of mirrors.
	uniformBaseline := Baseline{
		Exists: true,
		Tuple:  Tuple{Status: 404, Length: 16, Words: 3, Lines: 0, NormLen: 16},
	}
	matched, err = (&Baseliner{
		Fetch: &stubFetcher{answers: map[string]response{
			"": plainResponse(404, "404 page missing"),
		}},
		Resolver: &stubResolver{answers: map[string]verdict{"": verdictResolves}},
		Probes:   6, Rate: 1000, Burst: 100,
	}).ZoneMatches(context.Background(), "example.com", uniformBaseline,
		[]string{"mirror.example.com", "other.example.com"})
	if err != nil {
		t.Fatalf("ZoneMatches uniform: %v", err)
	}
	if len(matched) != 2 || matched[0] != "mirror.example.com" || matched[1] != "other.example.com" {
		t.Fatalf("uniform matches wrong: %v", matched)
	}
}

func TestZoneMatchesErrorsAndWallsStayCrawlable(t *testing.T) {
	baseline := Baseline{
		Exists: true,
		Tuple:  Tuple{Status: 404, Length: 16, Words: 3, Lines: 0, NormLen: 16},
	}
	// The fetcher errors on every request: no host is suppressed.
	fetcher := &stubFetcher{answers: map[string]response{
		"": {err: errors.New("connection refused")},
	}}
	baseliner := &Baseliner{
		Fetch: fetcher, Resolver: &stubResolver{answers: map[string]verdict{"": verdictResolves}},
		Probes: 6, Rate: 1000, Burst: 100,
	}
	matched, err := baseliner.ZoneMatches(context.Background(), "example.com", baseline,
		[]string{"app.example.com"})
	if err != nil {
		t.Fatalf("per-host transport error must be fail-soft: %v", err)
	}
	if len(matched) != 0 {
		t.Fatalf("errored hosts must stay crawlable: %v", matched)
	}

	// A wall-consistent host response is non-evidence, not a match.
	markers := []signatures.WallMarker{{
		Name:        "test-wall",
		StatusCodes: []int{403},
	}}
	wallFetcher := &stubFetcher{answers: map[string]response{
		"": plainResponse(403, "challenge"),
	}}
	matched, err = (&Baseliner{
		Fetch: wallFetcher, Resolver: &stubResolver{answers: map[string]verdict{"": verdictResolves}},
		Markers: markers, Probes: 6, Rate: 1000, Burst: 100,
	}).ZoneMatches(context.Background(), "example.com", baseline, []string{"walled.example.com"})
	if err != nil {
		t.Fatalf("ZoneMatches wall: %v", err)
	}
	if len(matched) != 0 {
		t.Fatalf("walled hosts must stay crawlable: %v", matched)
	}
}

func TestNoBaselineZoneMatchesNothing(t *testing.T) {
	baseliner := &Baseliner{
		Fetch: &stubFetcher{answers: map[string]response{
			"": plainResponse(404, "app"),
		}},
		Resolver: &stubResolver{answers: map[string]verdict{"": verdictResolves}},
		Probes:   6, Rate: 1000, Burst: 100,
	}
	matched, err := baseliner.ZoneMatches(context.Background(), "example.com",
		Baseline{}, []string{"app.example.com"})
	if err != nil {
		t.Fatalf("ZoneMatches: %v", err)
	}
	if len(matched) != 0 {
		t.Fatalf("no baseline means no suppression: %v", matched)
	}
}

func TestZoneCandidatesFromHosts(t *testing.T) {
	// Strict ancestors within the apex, plus the apex itself,
	// deduplicated and sorted. The deep host contributes
	// a.b.example.com as a strict ancestor.
	hosts := []string{
		"a.b.example.com", "c.b.example.com", "deep.a.b.example.com",
		"example.com",
	}
	zones := ZoneCandidates(hosts, "example.com")
	want := []string{"a.b.example.com", "b.example.com", "example.com"}
	if len(zones) != len(want) {
		t.Fatalf("zones %v, want %v", zones, want)
	}
	for i, zone := range want {
		if zones[i] != zone {
			t.Fatalf("zones[%d] = %q, want %q", i, zones[i], zone)
		}
	}

	// A host equals no zone except the apex itself: the host's own
	// name is never its own zone candidate.
	zones = ZoneCandidates([]string{"shop.example.co.uk"}, "example.co.uk")
	if len(zones) != 1 || zones[0] != "example.co.uk" {
		t.Fatalf("apex-only candidates wrong: %v", zones)
	}

	// Zone candidates never escape the public-suffix boundary: a
	// host is only decomposed down to its own apex.
	zones = ZoneCandidates([]string{"example.com"}, "other.org")
	if len(zones) != 1 || zones[0] != "other.org" {
		t.Fatalf("foreign hosts must not add zones: %v", zones)
	}

	// Suffix overlap without ownership adds nothing: a foreign host
	// whose labels end in the apex text is not under the apex.
	zones = ZoneCandidates([]string{"sub.evilexample.com"}, "example.com")
	if len(zones) != 1 || zones[0] != "example.com" {
		t.Fatalf("suffix-overlapping foreign host must not add zones: %v", zones)
	}
}

func TestPickRepresentative(t *testing.T) {
	if got := PickRepresentative([]string{"zeta.example.com", "alpha.example.com"}); got != "alpha.example.com" {
		t.Fatalf("representative %q, want alpha.example.com", got)
	}
	if got := PickRepresentative(nil); got != "" {
		t.Fatalf("empty match set must yield empty representative, got %q", got)
	}
}
