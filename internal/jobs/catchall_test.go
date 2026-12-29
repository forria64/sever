package jobs

import (
	"context"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/forria64/sever/internal/config"
	"github.com/forria64/sever/internal/discovery"
	"github.com/forria64/sever/internal/fetch"
	"github.com/forria64/sever/internal/gate"
	"github.com/forria64/sever/internal/scope"
	"github.com/forria64/sever/internal/signatures"
	"github.com/forria64/sever/internal/store"
)

// catchAllResolver answers every name with one address, the DNS shape
// of a wildcarded zone: every synthesized probe label resolves.
type catchAllResolver struct{}

func (catchAllResolver) LookupHost(_ context.Context, _ string) ([]net.IPAddr, error) {
	return []net.IPAddr{{IP: net.IPv4(192, 0, 2, 9)}}, nil
}

func (catchAllResolver) LookupCNAME(_ context.Context, _ string) (string, error) {
	return "", nil
}

func (catchAllResolver) LookupTXT(_ context.Context, _ string) ([]string, error) {
	return nil, nil
}

func (catchAllResolver) LookupNS(_ context.Context, _ string) ([]*net.NS, error) {
	return nil, nil
}

func (catchAllResolver) LookupMX(_ context.Context, _ string) ([]*net.MX, error) {
	return nil, nil
}

func (catchAllResolver) LookupSOA(_ context.Context, _ string) (*discovery.SOARecord, error) {
	return nil, nil
}

func (catchAllResolver) LookupCAA(_ context.Context, _ string) ([]*discovery.CAARecord, error) {
	return nil, nil
}

// samePageTransport redirects every request to one test server URL:
// the baseline probes and the host match probes all see an identical
// page, which is what a hall-of-mirrors wildcard app answers like.
type samePageTransport struct {
	target string
}

func (t samePageTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := http.NewRequestWithContext(req.Context(), http.MethodGet, t.target, nil)
	if err != nil {
		return nil, err
	}
	return http.DefaultTransport.RoundTrip(resp)
}

// TestCatchallDemotionHonorsForceLists pins the policy-layer contract:
// a force_active host matched to a wildcard baseline keeps its full
// crawl action, an unlisted host demotes to record, and a force_inactive
// host stays record. The store rows carry the same actions.
func TestCatchallDemotionHonorsForceLists(t *testing.T) {
	server := newCatchallPageServer(t)
	cfg, err := config.LoadDefault()
	if err != nil {
		t.Fatal(err)
	}
	cfg.Catchall.Probes = 3
	cfg.Catchall.MaxWorkers = 2
	cfg.Catchall.MaxRequestsPerSecond = 1000
	cfg.Catchall.Burst = 100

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

	ctx := context.Background()
	runID, err := db.StartRun(ctx, time.Now())
	if err != nil {
		t.Fatal(err)
	}

	mirror := "zzz.example.com" // lexicographically last: never the representative
	other := "other.example.com"
	inactive := "aaa.example.com"       // lexicographically first: representative of the zone
	forcedInactive := "mmm.example.com" // non-representative, demoted, force-inactive
	for _, host := range []string{mirror, other, inactive, forcedInactive} {
		if err := db.UpsertSubdomain(ctx, host, []string{"test"}, time.Now(), runID); err != nil {
			t.Fatal(err)
		}
	}

	runner := &StageRunner{Deps: StageDeps{
		Config:   cfg,
		Sigs:     &signatures.Sets{},
		Fetch:    newCatchallClient(t, server.URL),
		Resolver: catchAllResolver{},
		Logger:   slog.Default(),
	}}
	progress := Progress{Store: db, RunID: runID}

	forced := []string{mirror}
	suppressed := []string{inactive, forcedInactive}
	policy := gate.NewPolicy(gateConfigWithForceLists(forced, suppressed), zeroMatcherForTest())

	decisions := []gate.Decision{
		{Hostname: mirror, Class: gate.ClassCustomer, Action: gate.ActionFull},
		{Hostname: "other.example.com", Class: gate.ClassCustomer, Action: gate.ActionFull},
		{Hostname: inactive, Class: gate.ClassCustomer, Action: gate.ActionFull},
		{Hostname: forcedInactive, Class: gate.ClassCustomer, Action: gate.ActionFull},
	}
	decisions, err = runner.stageCatchall(ctx, db, "example.com", runID, progress, decisions, policy, zeroMatcherForTest())
	if err != nil {
		t.Fatalf("stageCatchall: %v", err)
	}
	events, _, err := db.ListLogEvents(ctx, store.LogFilter{ServerRunID: &runID, Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, event := range events {
		if !strings.HasSuffix(event.Event, "catchall done") {
			continue
		}
		found = true
		if !strings.Contains(event.Detail, "zones") || !strings.Contains(event.Detail, "matched hosts") {
			t.Fatalf("catchall summary detail = %q", event.Detail)
		}
	}
	if !found {
		t.Fatalf("missing catchall done summary in %+v", events)
	}

	actionByHost := map[string]gate.Action{}
	// The lexicographically first matched host is the representative
	// and stays customer-class by design; every other matched host
	// demotes.
	for _, decision := range decisions {
		if decision.Hostname == inactive {
			if decision.Class != gate.ClassCustomer {
				t.Fatalf("representative must stay customer-class: %+v", decision)
			}
			continue
		}
		if decision.Class != gate.ClassCatchAll {
			t.Fatalf("matched host %q must demote to catchall class: %+v", decision.Hostname, decision)
		}
		actionByHost[decision.Hostname] = decision.Action
	}

	// force_active survives the demotion: the operator declaration
	// wins because the policy layer is the only action decider.
	if actionByHost[mirror] != gate.ActionFull {
		t.Fatalf("force_active host must stay full after demotion: %+v", actionByHost)
	}
	// Unlisted and force_inactive demote to record-only. The
	// force-inactive host is not the representative, so it takes the
	// demotion path and the action assertion actually pins the branch.
	if actionByHost[other] != gate.ActionRecord {
		t.Fatalf("unlisted host must demote to record: %+v", actionByHost)
	}
	if actionByHost[forcedInactive] != gate.ActionRecord {
		t.Fatalf("force_inactive host must demote to record: %+v", actionByHost)
	}

	// The store rows carry the catchall class for the demoted hosts;
	// the representative keeps its store row untouched because the
	// demotion loop skips it entirely (no SetSubdomainGate call), so
	// the representative exemption covers the store too. A fixture row
	// never passed through the gate, so the representative reads empty
	// rather than customer.
	rows, err := db.ListSubdomains(ctx, "", 10)
	if err != nil {
		t.Fatal(err)
	}
	classByHost := map[string]string{}
	for _, row := range rows {
		classByHost[row.Hostname] = row.GateClass
	}
	if classByHost[mirror] != string(gate.ClassCatchAll) {
		t.Fatalf("store class for %q = %q, want catchall", mirror, classByHost[mirror])
	}
	if classByHost[other] != string(gate.ClassCatchAll) {
		t.Fatalf("store class for %q = %q, want catchall", other, classByHost[other])
	}
	if classByHost[forcedInactive] != string(gate.ClassCatchAll) {
		t.Fatalf("store class for %q = %q, want catchall", forcedInactive, classByHost[forcedInactive])
	}
	if classByHost[inactive] != "" {
		t.Fatalf("store class for representative %q = %q, want untouched empty", inactive, classByHost[inactive])
	}
}

// The next two helpers exist only to shape the gate config and the
// matcher the test needs; both are direct seams over production types.
func gateConfigWithForceLists(active, inactive []string) gate.PolicyOptions {
	return gate.PolicyOptions{ForceActive: active, ForceInactive: inactive}
}

func zeroMatcherForTest() scope.Matcher {
	m, err := scope.Parse(nil, nil, "example.com")
	if err != nil {
		panic(err)
	}
	return m
}

// newCatchallPageServer serves one identical page for every request:
// the hall-of-mirrors answer shape.
func newCatchallPageServer(t *testing.T) *httptest.Server {
	t.Helper()
	body := strings.Repeat("not found ", 100)
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(body))
	}))
}

// newCatchallClient builds a fetch client whose transport redirects
// every host-shaped request to the test server, so baseline and match
// probes both reach the identical page without network I/O.
func newCatchallClient(t *testing.T, target string) *fetch.Client {
	t.Helper()
	client := fetch.New(fetch.Config{
		UserAgent: "sever-test", Timeout: 5 * time.Second, MaxBodyBytes: 65536,
	})
	client.HTTP.Transport = samePageTransport{target: target}
	return client
}
