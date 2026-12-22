package surface

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/forria/sever/internal/fetch"
	"github.com/forria/sever/internal/signatures"
)

func enumTestClient() *fetch.Client {
	client := fetch.New(fetch.Config{
		Timeout:         5 * time.Second,
		MaxBodyBytes:    4096,
		MaxRedirectHops: 5,
	})
	client.HTTP.Transport = &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	}
	return client
}

func defaultEnumLimits() WordlistLimits {
	return WordlistLimits{
		MaxRequests:    100,
		BaselineProbes: 3,
		MaxBodyBytes:   4096,
	}
}

func TestWordlistProbeRecordsDifferentialHitsOnly(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/admin" {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte("<html><body>admin panel</body></html>"))
			return
		}
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte("not found"))
	}))
	defer server.Close()
	host := server.Listener.Addr().String()
	prober := &WordlistProber{
		Fetch:   enumTestClient(),
		Limits:  defaultEnumLimits(),
		InScope: func(string) bool { return true },
	}
	var hits []WordlistHit
	prober.OnHit = func(hit WordlistHit) error {
		hits = append(hits, hit)
		return nil
	}
	summary, err := prober.Probe(t.Context(), []string{host}, []string{"/admin", "/missing"})
	if err != nil {
		t.Fatalf("Probe: %v", err)
	}
	if len(hits) != 1 {
		t.Fatalf("hits = %+v, want 1", hits)
	}
	hit := hits[0]
	if hit.Hostname != host || hit.Path != "/admin" || hit.Kind != HitKindContent ||
		hit.StatusCode != 200 || hit.BaselineStatus != 404 || hit.ContentType != "text/html" {
		t.Fatalf("hit = %+v", hit)
	}
	if summary.Hits != 1 || summary.HostsProbed != 1 || summary.Requests != 5 {
		t.Fatalf("summary = %+v, want 1 hit, 1 host, 5 requests", summary)
	}
}

func TestWordlistProbeNormalizesReflectedToken(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = fmt.Fprintf(w, "no page at %s", r.URL.Path)
	}))
	defer server.Close()
	host := server.Listener.Addr().String()
	prober := &WordlistProber{Fetch: enumTestClient(), Limits: defaultEnumLimits()}
	summary, err := prober.Probe(t.Context(), []string{host}, []string{"/admin"})
	if err != nil {
		t.Fatalf("Probe: %v", err)
	}
	if summary.Hits != 0 || summary.Requests != 4 || summary.HostsProbed != 1 {
		t.Fatalf("reflected soft-404 summary = %+v, want 0 hits after 4 requests", summary)
	}
}

func TestMaskTokenLeavesGluedOccurrences(t *testing.T) {
	got := normalizeBody("xadmin admin administration admin", "admin")
	want := "xadmin {path} administration {path}"
	if got != want {
		t.Fatalf("normalizeBody = %q, want %q", got, want)
	}
}

func TestWordlistProbeDoesNotMaskTokenInsideWords(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte("Welcome to the administration portal"))
	}))
	defer server.Close()
	host := server.Listener.Addr().String()
	prober := &WordlistProber{Fetch: enumTestClient(), Limits: defaultEnumLimits()}
	summary, err := prober.Probe(t.Context(), []string{host}, []string{"/admin"})
	if err != nil {
		t.Fatalf("Probe: %v", err)
	}
	if summary.Hits != 0 || summary.Requests != 4 || summary.HostsProbed != 1 {
		t.Fatalf("shared-word soft-404 summary = %+v, want 0 hits after 4 requests", summary)
	}
}

func TestWordlistProbeSuppressesTemplateWordMatch(t *testing.T) {
	body := `<html><body><a href="/admin">Console</a> page not found</body></html>`
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(body))
	}))
	defer server.Close()
	host := server.Listener.Addr().String()
	prober := &WordlistProber{Fetch: enumTestClient(), Limits: defaultEnumLimits()}
	summary, err := prober.Probe(t.Context(), []string{host}, []string{"/admin"})
	if err != nil {
		t.Fatalf("Probe: %v", err)
	}
	if summary.Hits != 0 || summary.Requests != 4 || summary.HostsProbed != 1 {
		t.Fatalf("template word summary = %+v, want 0 hits after 4 requests", summary)
	}
}

func TestWordlistProbeClassifiesRouteExistenceHit(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/private" {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte("forbidden"))
			return
		}
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte("not found"))
	}))
	defer server.Close()
	host := server.Listener.Addr().String()
	prober := &WordlistProber{Fetch: enumTestClient(), Limits: defaultEnumLimits()}
	var hits []WordlistHit
	prober.OnHit = func(hit WordlistHit) error {
		hits = append(hits, hit)
		return nil
	}
	if _, err := prober.Probe(t.Context(), []string{host}, []string{"/private"}); err != nil {
		t.Fatalf("Probe: %v", err)
	}
	if len(hits) != 1 || hits[0].Kind != HitKindRoute || hits[0].StatusCode != 403 {
		t.Fatalf("hits = %+v, want one route hit at 403", hits)
	}
}

func TestWordlistProbeRecordsCrossHostRedirect(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/go" {
			http.Redirect(w, r, "https://other.example.com/landing", http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte("not found"))
	}))
	defer server.Close()
	host := server.Listener.Addr().String()
	prober := &WordlistProber{Fetch: enumTestClient(), Limits: defaultEnumLimits()}
	var hits []WordlistHit
	prober.OnHit = func(hit WordlistHit) error {
		hits = append(hits, hit)
		return nil
	}
	if _, err := prober.Probe(t.Context(), []string{host}, []string{"/go"}); err != nil {
		t.Fatalf("Probe: %v", err)
	}
	if len(hits) != 1 || hits[0].Kind != HitKindRedirect ||
		hits[0].RedirectTo != "other.example.com" {
		t.Fatalf("hits = %+v, want one redirect hit carrying the target host", hits)
	}
}

func TestWordlistProbeRecordsSameHostRedirect(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/go" {
			http.Redirect(w, r, "/landing", http.StatusFound)
			return
		}
		if r.URL.Path == "/landing" {
			_, _ = w.Write([]byte("landed"))
			return
		}
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte("not found"))
	}))
	defer server.Close()
	host := server.Listener.Addr().String()
	prober := &WordlistProber{Fetch: enumTestClient(), Limits: defaultEnumLimits()}
	var hits []WordlistHit
	prober.OnHit = func(hit WordlistHit) error {
		hits = append(hits, hit)
		return nil
	}
	if _, err := prober.Probe(t.Context(), []string{host}, []string{"/go"}); err != nil {
		t.Fatalf("Probe: %v", err)
	}
	if len(hits) != 1 || hits[0].Kind != HitKindRedirect ||
		hits[0].RedirectTo != "https://"+host+"/landing" {
		t.Fatalf("hits = %+v, want one same-host redirect hit", hits)
	}
}

func TestWordlistProbeRouteStatusOverridesRedirect(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/private" {
			http.Redirect(w, r, "/denied", http.StatusFound)
			return
		}
		if r.URL.Path == "/denied" {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte("forbidden"))
			return
		}
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte("not found"))
	}))
	defer server.Close()
	host := server.Listener.Addr().String()
	prober := &WordlistProber{Fetch: enumTestClient(), Limits: defaultEnumLimits()}
	var hits []WordlistHit
	prober.OnHit = func(hit WordlistHit) error {
		hits = append(hits, hit)
		return nil
	}
	if _, err := prober.Probe(t.Context(), []string{host}, []string{"/private"}); err != nil {
		t.Fatalf("Probe: %v", err)
	}
	if len(hits) != 1 || hits[0].Kind != HitKindRoute || hits[0].StatusCode != 403 ||
		hits[0].RedirectTo != "" {
		t.Fatalf("hits = %+v, want one route hit without redirect_to", hits)
	}
}

func TestWordlistProbeStopsOnRateLimit(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer server.Close()
	host := server.Listener.Addr().String()
	prober := &WordlistProber{Fetch: enumTestClient(), Limits: defaultEnumLimits()}
	summary, err := prober.Probe(t.Context(), []string{host}, []string{"/admin", "/login"})
	if err != nil {
		t.Fatalf("Probe: %v", err)
	}
	if !summary.RateLimited || summary.Requests != 1 || summary.Hits != 0 {
		t.Fatalf("summary = %+v, want rate limited after one request", summary)
	}
}

func TestWordlistProbeStopsHostOnWall(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/admin" {
			_, _ = w.Write([]byte("Just a Moment..."))
			return
		}
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte("not found"))
	}))
	defer server.Close()
	host := server.Listener.Addr().String()
	prober := &WordlistProber{
		Fetch:  enumTestClient(),
		Limits: defaultEnumLimits(),
		Markers: []signatures.WallMarker{{
			Name:        "test-wall",
			BodyRegexes: []*regexp.Regexp{regexp.MustCompile(`Just a Moment\.\.\.`)},
		}},
	}
	summary, err := prober.Probe(t.Context(), []string{host}, []string{"/admin", "/login"})
	if err != nil {
		t.Fatalf("Probe: %v", err)
	}
	if summary.HostsWall != 1 || summary.Hits != 0 {
		t.Fatalf("summary = %+v, want the host walled with no hit", summary)
	}
	// Baseline (3) plus the one candidate that hit the wall: the host
	// stopped before the next word.
	if summary.Requests != 4 {
		t.Fatalf("requests = %d, want 4", summary.Requests)
	}
}

func TestWordlistProbeStopsOnCandidateRateLimit(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/limited" {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte("not found"))
	}))
	defer server.Close()
	host := server.Listener.Addr().String()
	prober := &WordlistProber{Fetch: enumTestClient(), Limits: defaultEnumLimits()}
	summary, err := prober.Probe(t.Context(), []string{host}, []string{"/limited", "/next"})
	if err != nil {
		t.Fatalf("Probe: %v", err)
	}
	if !summary.RateLimited || summary.Requests != 4 || summary.Hits != 0 ||
		summary.HostsProbed != 1 {
		t.Fatalf("summary = %+v, want candidate 429 to stop after 4 requests", summary)
	}
}

func TestWordlistProbeRespectsRequestBudget(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte("not found"))
	}))
	defer server.Close()
	host := server.Listener.Addr().String()
	limits := defaultEnumLimits()
	limits.BaselineProbes = 2
	limits.MaxRequests = 3
	prober := &WordlistProber{Fetch: enumTestClient(), Limits: limits}
	summary, err := prober.Probe(t.Context(), []string{host}, []string{"/admin", "/login"})
	if err != nil {
		t.Fatalf("Probe: %v", err)
	}
	if !summary.BudgetExhausted || summary.Requests != 3 {
		t.Fatalf("summary = %+v, want budget exhausted after 3 requests", summary)
	}
}

func TestWordlistProbeSkipsOutOfScopeHosts(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer server.Close()
	host := server.Listener.Addr().String()
	prober := &WordlistProber{
		Fetch:   enumTestClient(),
		Limits:  defaultEnumLimits(),
		InScope: func(string) bool { return false },
	}
	summary, err := prober.Probe(t.Context(), []string{host}, []string{"/admin"})
	if err != nil {
		t.Fatalf("Probe: %v", err)
	}
	if summary.Requests != 0 || summary.HostsProbed != 0 {
		t.Fatalf("out-of-scope host was probed: %+v", summary)
	}
}

func TestWordlistProbeSkipsHostWithoutBaseline(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	host := server.Listener.Addr().String()
	server.Close()
	prober := &WordlistProber{Fetch: enumTestClient(), Limits: defaultEnumLimits()}
	summary, err := prober.Probe(t.Context(), []string{host}, []string{"/admin"})
	if err != nil {
		t.Fatalf("Probe: %v", err)
	}
	if summary.HostsSkipped != 1 || summary.Requests != 3 || summary.HostsProbed != 0 ||
		summary.Hits != 0 {
		t.Fatalf("summary = %+v, want the unreachable host skipped after 3 requests", summary)
	}
}

func TestWordlistProbePropagatesOnHitError(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/admin" {
			_, _ = w.Write([]byte("admin panel"))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer server.Close()
	host := server.Listener.Addr().String()
	errStore := errors.New("store offline")
	prober := &WordlistProber{
		Fetch:  enumTestClient(),
		Limits: defaultEnumLimits(),
		OnHit:  func(WordlistHit) error { return errStore },
	}
	if _, err := prober.Probe(t.Context(), []string{host}, []string{"/admin"}); !errors.Is(err, errStore) {
		t.Fatalf("Probe error = %v, want store error", err)
	}
}

func TestWordlistProbeStopsHostOnBaselineWall(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("Just a Moment..."))
	}))
	defer server.Close()
	host := server.Listener.Addr().String()
	prober := &WordlistProber{
		Fetch:  enumTestClient(),
		Limits: defaultEnumLimits(),
		Markers: []signatures.WallMarker{{
			Name:        "test-wall",
			BodyRegexes: []*regexp.Regexp{regexp.MustCompile(`Just a Moment\.\.\.`)},
		}},
	}
	summary, err := prober.Probe(t.Context(), []string{host}, []string{"/admin"})
	if err != nil {
		t.Fatalf("Probe: %v", err)
	}
	if summary.HostsWall != 1 || summary.HostsProbed != 0 || summary.Requests != 1 || summary.Hits != 0 {
		t.Fatalf("summary = %+v, want wall during calibration after one request", summary)
	}
}

func TestWordlistProbeSkipsUnstableBaseline(t *testing.T) {
	var requests atomic.Int64
	bodies := []string{"short", strings.Repeat("x", 400), "tiny"}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(bodies[int(requests.Add(1))%len(bodies)]))
	}))
	defer server.Close()
	host := server.Listener.Addr().String()
	prober := &WordlistProber{Fetch: enumTestClient(), Limits: defaultEnumLimits()}
	summary, err := prober.Probe(t.Context(), []string{host}, []string{"/admin"})
	if err != nil {
		t.Fatalf("Probe: %v", err)
	}
	if summary.HostsSkipped != 1 || summary.HostsProbed != 0 || summary.Requests != 3 || summary.Hits != 0 {
		t.Fatalf("summary = %+v, want unstable baseline skipped after 3 requests", summary)
	}
}

func TestWordlistProbeLengthBandSuppressesSameStatusAnswer(t *testing.T) {
	var requests atomic.Int64
	words := []string{"alpha", "bravo", "civic", "delta", "epoch"}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/found":
			_, _ = w.Write([]byte("found page"))
			return
		case "/admin":
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte("missing bravo!"))
			return
		case "/long":
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte("missing " + strings.Repeat("x", 30)))
			return
		}
		w.WriteHeader(http.StatusNotFound)
		_, _ = fmt.Fprintf(w, "missing %s", words[int(requests.Add(1))%len(words)])
	}))
	defer server.Close()
	host := server.Listener.Addr().String()
	prober := &WordlistProber{Fetch: enumTestClient(), Limits: defaultEnumLimits()}
	var hits []WordlistHit
	prober.OnHit = func(hit WordlistHit) error {
		hits = append(hits, hit)
		return nil
	}
	summary, err := prober.Probe(t.Context(), []string{host},
		[]string{"/admin", "/long", "/found"})
	if err != nil {
		t.Fatalf("Probe: %v", err)
	}
	if summary.Hits != 2 || summary.HostsProbed != 1 || summary.Requests != 6 {
		t.Fatalf("summary = %+v, want two hits after 6 requests", summary)
	}
	if len(hits) != 2 || hits[0].Path != "/long" || hits[1].Path != "/found" {
		t.Fatalf("hits = %+v, want /long and /found content hits", hits)
	}
}
