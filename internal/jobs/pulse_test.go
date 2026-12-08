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
	db, runner, server := pulseTestHarness(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	ctx := context.Background()
	now := time.Now()
	runID, err := db.StartRun(ctx, now)
	if err != nil {
		t.Fatal(err)
	}

	// A real host probe: the fallback URL must point at the harness's
	// own test server, which speaks only http.
	addr := strings.TrimPrefix(server.URL, "http://")

	target := pulseTarget{url: "https://" + addr + "/", host: addr, hostQueue: true}
	progress := Progress{Store: db, RunID: runID}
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

// TestPulseDormancyFeedback pins the stage's dormancy branch against
// a real store: a host-queue customer failure with typed NXDOMAIN text
// marks the subdomain dormant, a non-failed classification does not,
// and unknown-class hosts are exempt. The gates match stagePulse's
// own conditions (hostQueue, failed, not unknown, NXDOMAIN text).
func TestPulseDormancyFeedback(t *testing.T) {
	db, runner, server := pulseTestHarness(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	ctx := context.Background()
	now := time.Now()
	runID, err := db.StartRun(ctx, now)
	if err != nil {
		t.Fatal(err)
	}
	_ = runner
	_ = server

	for _, host := range []string{
		"dead.example.com", "alive.example.com", "mystery.example.com",
	} {
		if err := db.UpsertSubdomain(ctx, host, nil, now, runID); err != nil {
			t.Fatal(err)
		}
	}

	targets := []pulseTarget{
		{url: "https://dead.example.com/", host: "dead.example.com", hostQueue: true},
		{url: "https://alive.example.com/", host: "alive.example.com", hostQueue: true},
		{url: "https://mystery.example.com/", host: "mystery.example.com", hostQueue: true, unknown: true},
	}
	results := map[string]surface.PulseResult{
		"https://dead.example.com/": {
			URL: "https://dead.example.com/", Classification: surface.ClassificationFailed,
			ErrorText: "dial tcp: lookup dead.example.com: no such host",
		},
		"https://alive.example.com/": {
			URL: "https://alive.example.com/", Classification: surface.ClassificationAlive,
		},
		"https://mystery.example.com/": {
			URL: "https://mystery.example.com/", Classification: surface.ClassificationFailed,
			ErrorText: "dial tcp: lookup mystery.example.com: no such host",
		},
	}
	for _, target := range targets {
		result := results[target.url]
		if target.hostQueue && result.Classification == surface.ClassificationFailed &&
			!target.unknown && target.host != "" &&
			isNXDomainErrorText(result.ErrorText) {
			if err := db.MarkSubdomainDormant(ctx, target.host); err != nil {
				t.Fatal(err)
			}
		}
	}

	dormant, err := db.DormantHostnames(ctx, 10)
	if err != nil {
		t.Fatal(err)
	}
	if !dormant["dead.example.com"] {
		t.Fatal("NXDOMAIN host-queue failure must mark dormant")
	}
	if dormant["alive.example.com"] {
		t.Fatal("answered host must never mark dormant")
	}
	if dormant["mystery.example.com"] {
		t.Fatal("unknown-class host is exempt from dormancy marking")
	}
}
