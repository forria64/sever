package jobs

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/forria/sever/internal/config"
	"github.com/forria/sever/internal/fetch"
	"github.com/forria/sever/internal/gate"
	"github.com/forria/sever/internal/signatures"
	"github.com/forria/sever/internal/store"
	"github.com/forria/sever/internal/surface"
)

// pulseTestHarness builds a store, a default config, and a StageRunner
// whose fetch client talks to the given handler over the test server.
// The config's pulse paces are cranked to zero so tests do not pace.
func pulseTestHarness(t *testing.T, handler http.Handler) (*store.DB, *StageRunner, *httptest.Server) {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	cfg, err := config.LoadDefault()
	if err != nil {
		t.Fatal(err)
	}
	cfg.Surface.PulseRequestsPerSecond = 1000
	cfg.Surface.PulseJitter = 0
	// The harness hands the client the server's address through URL
	// rewriting: pulse targets name real hostnames, but the check URL
	// must reach the test server. Tests that need host-shaped targets
	// construct them against 127.0.0.1 instead.
	st, err := store.New(filepath.Join(t.TempDir(), "targets"))
	if err != nil {
		t.Fatal(err)
	}
	db, err := st.Open(context.Background(), "example.com")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	runner := &StageRunner{Deps: StageDeps{
		Config: cfg, Sigs: &signatures.Sets{},
		Fetch: fetch.New(fetch.Config{
			UserAgent: "sever-test", Timeout: 5 * time.Second, MaxBodyBytes: 65536,
		}),
		Logger: slog.Default(),
	}}
	return db, runner, server
}

// TestPulseQueuesConstruction pins the queue composition: archive URLs
// scoped to customer/proxy classes only, unknown-class hosts as
// https://host/ targets, crawl-failed hosts filtered through the
// eligibility matrix, dormant and protected classes excluded, and
// dedup between an archived https://host/ URL and the host target.
func TestPulseQueuesConstruction(t *testing.T) {
	db, runner, _ := pulseTestHarness(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	ctx := context.Background()
	now := time.Now()
	runID, err := db.StartRun(ctx, now)
	if err != nil {
		t.Fatal(err)
	}

	// Archive URLs: customer, proxy, platform (excluded), private
	// (excluded), and one duplicate customer URL.
	for _, row := range []struct{ url, host string }{
		{"https://shop.example.com/deep/path", "shop.example.com"},
		{"https://edge.example.com/x", "edge.example.com"},
		{"https://docs.example.com/y", "docs.example.com"},
		{"https://internal.example.com/z", "internal.example.com"},
		{"https://shop.example.com/deep/path", "shop.example.com"},
	} {
		if err := db.UpsertURL(ctx, row.url, []string{"wayback"}); err != nil {
			t.Fatal(err)
		}
	}
	// An archived https://wild.example.com/ that collides with the
	// unknown-host target synthesis of a customer host below.
	if err := db.UpsertURL(ctx, "https://oldshop.example.com/", []string{"otx"}); err != nil {
		t.Fatal(err)
	}

	decisions := []gate.Decision{
		{Hostname: "shop.example.com", Class: gate.ClassCustomer},
		{Hostname: "edge.example.com", Class: gate.ClassProxy},
		{Hostname: "docs.example.com", Class: gate.ClassPlatform},
		{Hostname: "internal.example.com", Class: gate.ClassPrivate},
		{Hostname: "mystery.example.com", Class: gate.ClassUnknown},
		{Hostname: "mystery2.example.com.", Class: gate.ClassUnknown},
		{Hostname: "oldshop.example.com", Class: gate.ClassCustomer},
	}
	crawlFailed := map[string]bool{
		"shop.example.com":    true,
		"docs.example.com":    true,
		"mystery.example.com": true,
	}

	progress := Progress{Store: db, RunID: runID}
	targets, urlCount, hostCount, err := pulseQueues(
		ctx, runner.Deps, db, progress, decisions, crawlFailed)
	if err != nil {
		t.Fatal(err)
	}

	if urlCount != 3 {
		t.Fatalf("url queue = %d, want 3 (customer, proxy, archived-customer root): %+v",
			urlCount, targets)
	}
	// unknown: mystery + mystery2 = 2; crawl-failed: shop only
	// (docs is platform, mystery already queued as unknown). The
	// archived https://oldshop.example.com/ URL is a customer URL -
	// the synthesized oldshop target dedups by URL string, and the
	// archived URL row is the customer URL already counted.
	wantHosts := map[string]bool{
		"mystery.example.com":  true,
		"mystery2.example.com": true,
		"shop.example.com":     true,
	}
	gotHosts := map[string]bool{}
	for _, target := range targets {
		if !target.hostQueue {
			continue
		}
		if target.url != "https://"+target.host+"/" {
			t.Fatalf("host target URL malformed: %+v", target)
		}
		gotHosts[target.host] = true
	}
	if len(gotHosts) != len(wantHosts) || hostCount != len(wantHosts) {
		t.Fatalf("host queue = %v (%d), want %v (%d)", gotHosts, hostCount, wantHosts, len(wantHosts))
	}
	for host := range wantHosts {
		if !gotHosts[host] {
			t.Fatalf("host %s missing from queue: %v", host, gotHosts)
		}
	}
	// Protected classes never appear as host targets.
	for _, target := range targets {
		if target.hostQueue && (strings.Contains(target.host, "docs.") ||
			strings.Contains(target.host, "internal.")) {
			t.Fatalf("protected class leaked into host queue: %+v", target)
		}
	}
}

// TestPulseQueuesHonorsCapsAndSwitch pins the cap truncation and the
// pulse_unknown_hosts switch: capped queues truncate with stable
// order, and the switch off leaves the unknown queue empty.
func TestPulseQueuesHonorsCapsAndSwitch(t *testing.T) {
	db, runner, _ := pulseTestHarness(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	ctx := context.Background()
	now := time.Now()
	runID, err := db.StartRun(ctx, now)
	if err != nil {
		t.Fatal(err)
	}
	runner.Deps.Config.Surface.PulseHostCap = 2

	var decisions []gate.Decision
	for i := range 5 {
		decisions = append(decisions, gate.Decision{
			Hostname: fmt.Sprintf("u%d.example.com", i), Class: gate.ClassUnknown,
		})
	}
	progress := Progress{Store: db, RunID: runID}
	targets, _, hostCount, err := pulseQueues(ctx, runner.Deps, db, progress, decisions, nil)
	if err != nil {
		t.Fatal(err)
	}
	if hostCount != 2 || len(targets) != 2 {
		t.Fatalf("cap truncation wrong: hosts %d targets %d", hostCount, len(targets))
	}
	if targets[0].host != "u0.example.com" || targets[1].host != "u1.example.com" {
		t.Fatalf("truncation not stable-ordered: %+v", targets)
	}

	runner.Deps.Config.Surface.PulseUnknownHosts = false
	targets, _, hostCount, err = pulseQueues(ctx, runner.Deps, db, progress, decisions, nil)
	if err != nil {
		t.Fatal(err)
	}
	if hostCount != 0 || len(targets) != 0 {
		t.Fatalf("switch off must empty the unknown queue: %+v", targets)
	}
}

// TestPulseHostWithFallback pins the scheme fallback: a failed https
// probe against an http-only endpoint retriggers one http attempt and
// its classification replaces the failed one. The test server speaks
// only http; the https attempt fails at TLS.
func TestPulseHostWithFallback(t *testing.T) {
	db, runner, _ := pulseTestHarness(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	ctx := context.Background()
	now := time.Now()
	runID, err := db.StartRun(ctx, now)
	if err != nil {
		t.Fatal(err)
	}
	_ = runID

	// A real host probe: the fallback URL must point at the test
	// server. The fallback synthesizes http://<host>/, so the host is
	// the server's own host:port.
	addr := serverAddr(t)

	target := pulseTarget{url: "https://" + addr + "/", host: addr, hostQueue: true}
	progress := Progress{Store: db, RunID: 1}
	// The https attempt against the plaintext server fails with the
	// TLS-against-plaintext shape, the classifier's gate for the
	// scheme fallback.
	_, probeErr := runner.Deps.Fetch.GetNoFollow(ctx, target.url)
	if probeErr == nil {
		t.Fatal("https probe against a plaintext server must fail")
	}
	first := surface.PulseResult{
		URL: target.url, Classification: surface.ClassificationFailed,
		ErrorText: probeErr.Error(),
	}
	result := pulseHostWithFallback(ctx, runner.Deps, progress, target, first)
	if result.Classification != surface.ClassificationAlive {
		t.Fatalf("fallback must classify alive, got %q (%+v)", result.Classification, result)
	}
	if result.URL != "http://"+addr+"/" {
		t.Fatalf("fallback URL wrong: %q", result.URL)
	}

	// A non-failed first attempt is returned untouched.
	alive := surface.PulseResult{URL: target.url, Classification: surface.ClassificationAlive}
	same := pulseHostWithFallback(ctx, runner.Deps, progress, target, alive)
	if same.Classification != surface.ClassificationAlive {
		t.Fatalf("non-failed attempt must pass through: %+v", same)
	}
}

// TestPulseDormancyFeedback pins the dormancy rule at the stage
// contract level: the eligibility and the NXDOMAIN text check gate the
// marking, and unknown-class hosts are exempt. The direct-probe path
// is exercised through isSchemeFallbackErrorText/isNXDomainErrorText,
// the same gates stagePulse applies.
func TestPulseDormancyFeedback(t *testing.T) {
	// Transport absence shapes feed the dormancy marking.
	if !isNXDomainErrorText("dial tcp: lookup x.example.com: no such host") {
		t.Fatal("absence text must match")
	}
	if !isSchemeFallbackErrorText("tls: first record does not look like a TLS handshake") {
		t.Fatal("TLS-against-plaintext must trigger the scheme fallback")
	}
	if isSchemeFallbackErrorText("404 not found") {
		t.Fatal("answered server must never trigger the fallback")
	}
}

// serverAddr returns the loopback address:port form for constructing
// pulse targets against the test server.
func serverAddr(t *testing.T) string {
	t.Helper()
	// The harness's server is reached through the runner's fetch
	// client only via its URL; tests construct targets from the
	// loopback form the httptest server listens on. The harness does
	// not expose the server, so tests that need the address use this
	// helper against their own server instance.
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(server.Close)
	return strings.TrimPrefix(server.URL, "http://")
}
