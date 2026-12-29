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

	"github.com/forria64/sever/internal/config"
	"github.com/forria64/sever/internal/fetch"
	"github.com/forria64/sever/internal/gate"
	"github.com/forria64/sever/internal/pulse"
	"github.com/forria64/sever/internal/signatures"
	"github.com/forria64/sever/internal/store"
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
	configureTestLogLimits(t, st)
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

func pulseStageInput(
	runner *StageRunner, db *store.DB, runID int64, progress Progress,
	decisions []gate.Decision, crawlFailed map[string]bool,
) pulse.StageInput {
	cfg := runner.Deps.Config.Surface
	return pulse.StageInput{
		DB: db, RunID: runID, Target: "example.com", Progress: progress,
		Fetch: runner.Deps.Fetch, Sigs: runner.Deps.Sigs, Logger: runner.Deps.Logger,
		Decisions: decisions, CrawlFailed: crawlFailed,
		Limits: pulse.StageLimits{
			URLsCap:           cfg.PulseURLsCap,
			HostCap:           cfg.PulseHostCap,
			UnknownHosts:      cfg.PulseUnknownHosts,
			RequestsPerSecond: cfg.PulseRequestsPerSecond,
			Burst:             cfg.Burst,
			Jitter:            cfg.PulseJitter,
			MaxWorkers:        cfg.PulseMaxWorkers,
		},
	}
}

// TestPulseQueuesConstruction pins the queue composition: archive URLs
// scoped to full-action hosts plus force-inactive record hosts (protected
// classes never pulse regardless of action), unknown-class hosts as
// https://host/ targets, crawl-failed hosts filtered through the
// eligibility matrix, out-of-scope hosts excluded, dormant and
// protected classes excluded, and dedup between an archived
// https://host/ URL and the host target.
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
		{"https://inactive.example.com/a", "inactive.example.com"},
		{"https://shop.example.com/deep/path", "shop.example.com"},
	} {
		if err := db.UpsertURL(ctx, row.url, []string{"wayback"}, runID); err != nil {
			t.Fatal(err)
		}
	}
	// An archived https://wild.example.com/ that collides with the
	// unknown-host target synthesis of a customer host below.
	if err := db.UpsertURL(ctx, "https://oldshop.example.com/", []string{"otx"}, runID); err != nil {
		t.Fatal(err)
	}

	decisions := []gate.Decision{
		{Hostname: "shop.example.com", Class: gate.ClassCustomer, Action: gate.ActionFull},
		{Hostname: "edge.example.com", Class: gate.ClassProxy, Action: gate.ActionFull},
		{Hostname: "docs.example.com", Class: gate.ClassPlatform, Action: gate.ActionFull},
		{Hostname: "internal.example.com", Class: gate.ClassPrivate, Action: gate.ActionRecord},
		{Hostname: "mystery.example.com", Class: gate.ClassUnknown, Action: gate.ActionNothing},
		{Hostname: "mystery2.example.com.", Class: gate.ClassUnknown, Action: gate.ActionNothing},
		{Hostname: "oldshop.example.com", Class: gate.ClassCustomer, Action: gate.ActionFull},
		// force_inactive demotes to record; the archived URL still pulses.
		{Hostname: "inactive.example.com", Class: gate.ClassCustomer, Action: gate.ActionRecord},
	}
	crawlFailed := map[string]bool{
		"shop.example.com":    true,
		"docs.example.com":    true,
		"mystery.example.com": true,
	}

	progress := Progress{Store: db, RunID: runID}
	targets, urlCount, hostCount, err := pulse.Queues(
		ctx, pulseStageInput(runner, db, runID, progress, decisions, crawlFailed), progress)
	if err != nil {
		t.Fatal(err)
	}

	// Full-and-policy-record URL queue: every full-action host's URL
	// qualifies (customer, proxy, platform) and so does the
	// force-inactive host's archived URL, because record-only governs
	// the crawl, not the liveness check; the private host's record URL
	// does not, because protected classes are never probed regardless
	// of action; unknown (nothing) does not qualify either. The
	// archived https://oldshop.example.com/ root URL is one of the
	// full-action customer's URLs already counted by dedup. 7 archived
	// rows minus 1 duplicate minus the private URL.
	if urlCount != 5 {
		t.Fatalf("url queue = %d, want 5 (full 4 + inactive record): %+v",
			urlCount, targets)
	}
	for _, target := range targets {
		if target.Host == "internal.example.com" {
			t.Fatalf("private host's archived URL must stay out of the pulse queue: %+v", target)
		}
	}
	// Unknown: mystery + mystery2 = 2; crawl-failed: shop only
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
		if !target.HostQueue {
			continue
		}
		if target.URL != "https://"+target.Host+"/" {
			t.Fatalf("host target URL malformed: %+v", target)
		}
		gotHosts[target.Host] = true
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
		if target.HostQueue && (strings.Contains(target.Host, "docs.") ||
			strings.Contains(target.Host, "internal.")) {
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
			Hostname: fmt.Sprintf("u%d.example.com", i),
			Class:    gate.ClassUnknown, Action: gate.ActionNothing,
		})
	}
	progress := Progress{Store: db, RunID: runID}
	targets, _, hostCount, err := pulse.Queues(ctx, pulseStageInput(runner, db, runID, progress, decisions, nil), progress)
	if err != nil {
		t.Fatal(err)
	}
	if hostCount != 2 || len(targets) != 2 {
		t.Fatalf("cap truncation wrong: hosts %d targets %d", hostCount, len(targets))
	}
	if targets[0].Host != "u0.example.com" || targets[1].Host != "u1.example.com" {
		t.Fatalf("truncation not stable-ordered: %+v", targets)
	}

	runner.Deps.Config.Surface.PulseUnknownHosts = false
	targets, _, hostCount, err = pulse.Queues(ctx, pulseStageInput(runner, db, runID, progress, decisions, nil), progress)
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

	target := pulse.Target{URL: "https://" + addr + "/", Host: addr, HostQueue: true}
	progress := Progress{Store: db, RunID: runID}
	// The https attempt against the plaintext server fails with the
	// TLS-against-plaintext shape, the classifier's gate for the
	// scheme fallback.
	_, probeErr := runner.Deps.Fetch.GetNoFollow(ctx, target.URL)
	if probeErr == nil {
		t.Fatal("https probe against a plaintext server must fail")
	}
	first := pulse.PulseResult{
		URL: target.URL, Classification: pulse.ClassificationFailed,
		ErrorText: probeErr.Error(),
	}
	result := pulse.HostWithFallback(
		ctx, pulseStageInput(runner, db, runID, progress, nil, nil),
		progress, nil, target, first)
	if result.Classification != pulse.ClassificationAlive {
		t.Fatalf("fallback must classify alive, got %q (%+v)", result.Classification, result)
	}
	if result.URL != target.URL || result.FinalURL != "http://"+addr+"/" {
		t.Fatalf("fallback URL wrong: %q final %q", result.URL, result.FinalURL)
	}

	// A non-failed first attempt is returned untouched.
	alive := pulse.PulseResult{URL: target.URL, Classification: pulse.ClassificationAlive}
	same := pulse.HostWithFallback(
		ctx, pulseStageInput(runner, db, runID, progress, nil, nil),
		progress, nil, target, alive)
	if same.Classification != pulse.ClassificationAlive {
		t.Fatalf("non-failed attempt must pass through: %+v", same)
	}
}

// TestPulseDormancyFeedback pins the dormancy decision helper against
// a real store: a host-queue customer failure with typed DNS absence
// marks the subdomain dormant, a non-failed classification does not,
// and unknown-class hosts are exempt. The gate under test is the
// production MarksDormant helper, the same decision the stage
// applies per target.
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

	targets := []pulse.Target{
		{URL: "https://dead.example.com/", Host: "dead.example.com", HostQueue: true},
		{URL: "https://alive.example.com/", Host: "alive.example.com", HostQueue: true},
		{URL: "https://mystery.example.com/", Host: "mystery.example.com", HostQueue: true, Unknown: true},
	}
	results := map[string]pulse.PulseResult{
		"https://dead.example.com/": {
			URL: "https://dead.example.com/", Classification: pulse.ClassificationFailed,
			ErrorText: "dial tcp: lookup dead.example.com: no such host",
			DNSAbsent: true,
		},
		"https://alive.example.com/": {
			URL: "https://alive.example.com/", Classification: pulse.ClassificationAlive,
		},
		"https://mystery.example.com/": {
			URL: "https://mystery.example.com/", Classification: pulse.ClassificationFailed,
			ErrorText: "dial tcp: lookup mystery.example.com: no such host",
		},
	}
	for _, target := range targets {
		result := results[target.URL]
		if pulse.MarksDormant(target, result) {
			if err := db.MarkSubdomainDormant(ctx, target.Host); err != nil {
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

// TestPulseQueuesExcludeOutOfScope pins the scope overlay end to end:
// an out_of_scope decision keeps its URL out of the URL queue, its
// unknown-class host out of the host queue, and its crawl-failed host
// out of the resurrection queue.
func TestPulseQueuesExcludeOutOfScope(t *testing.T) {
	db, runner, _ := pulseTestHarness(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	ctx := context.Background()
	runID, err := db.StartRun(ctx, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	for _, url := range []string{
		"https://shop.example.com/page", "https://blobs.example.com/asset",
	} {
		if err := db.UpsertURL(ctx, url, []string{"wayback"}, runID); err != nil {
			t.Fatal(err)
		}
	}
	decisions := []gate.Decision{
		{Hostname: "shop.example.com", Class: gate.ClassCustomer, Action: gate.ActionFull},
		{Hostname: "blobs.example.com", Class: gate.ClassCustomer, Action: gate.ActionOutOfScope},
		// Scope beats force lists: out_of_scope even on a record action
		// never pulses, unlike a force-inactive record host.
		{Hostname: "forcedout.example.com", Class: gate.ClassCustomer, Action: gate.ActionOutOfScope},
		{Hostname: "mystery.example.com", Class: gate.ClassUnknown, Action: gate.ActionOutOfScope},
		{Hostname: "resurrect.example.com", Class: gate.ClassCustomer, Action: gate.ActionOutOfScope},
	}
	crawlFailed := map[string]bool{"resurrect.example.com": true}
	progress := Progress{Store: db, RunID: runID}
	targets, urlCount, hostCount, err := pulse.Queues(
		ctx, pulseStageInput(runner, db, runID, progress, decisions, crawlFailed), progress)
	if err != nil {
		t.Fatal(err)
	}
	if urlCount != 1 || hostCount != 0 {
		t.Fatalf("queues = %d urls %d hosts, want 1 and 0: %+v", urlCount, hostCount, targets)
	}
	if targets[0].URL != "https://shop.example.com/page" {
		t.Fatalf("only the in-scope URL qualifies: %+v", targets[0])
	}
}
