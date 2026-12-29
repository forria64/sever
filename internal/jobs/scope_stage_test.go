package jobs

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/forria64/sever/internal/config"
	"github.com/forria64/sever/internal/discovery"
	"github.com/forria64/sever/internal/fetch"
	"github.com/forria64/sever/internal/gate"
	"github.com/forria64/sever/internal/scope"
	"github.com/forria64/sever/internal/signatures"
)

func TestStageIPSkipsOutOfScopeHostnames(t *testing.T) {
	cfg, err := config.LoadDefault()
	if err != nil {
		t.Fatal(err)
	}
	db, runID := newSummaryTestDB(t)
	ctx := context.Background()
	if err := db.UpsertSubdomain(ctx, "excluded.example.com", []string{"test"}, time.Now(), runID); err != nil {
		t.Fatal(err)
	}
	matcher, err := scope.Parse([]string{"app.example.com"}, []string{"excluded.example.com"}, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	client := fetch.New(fetch.Config{Timeout: time.Second, MaxBodyBytes: 1024})
	runner := &StageRunner{Deps: StageDeps{
		Config: cfg, Sigs: &signatures.Sets{}, Fetch: client,
	}}
	progress := Progress{Store: db, RunID: runID}
	if err := runner.stageIP(ctx, db, Domain("example.com"), runID, progress, matcher); err != nil {
		t.Fatal(err)
	}
	rows, err := db.ListSubdomains(ctx, "", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].Resolution != "out-of-scope" || len(rows[0].IPs) != 0 {
		t.Fatalf("out-of-scope host was resolved: %+v", rows)
	}
}

// mapResolver answers configured names and types everything else as
// NXDOMAIN so ip-stage tests never touch the network.
type mapResolver struct {
	catchAllResolver
	hosts map[string][]net.IPAddr
}

func (r mapResolver) LookupHost(_ context.Context, name string) ([]net.IPAddr, error) {
	if addrs, ok := r.hosts[name]; ok {
		return addrs, nil
	}
	return nil, &discovery.ResolveError{Kind: discovery.ErrorNXDomain, Name: name}
}

func TestStageIPSkipsCIDRExcludedResolvedAddresses(t *testing.T) {
	cfg, err := config.LoadDefault()
	if err != nil {
		t.Fatal(err)
	}
	db, runID := newSummaryTestDB(t)
	ctx := context.Background()
	if err := db.UpsertSubdomain(ctx, "blocked.example.com", []string{"test"}, time.Now(), runID); err != nil {
		t.Fatal(err)
	}
	matcher, err := scope.Parse(nil, []string{"203.0.113.0/24"}, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	resolver := mapResolver{hosts: map[string][]net.IPAddr{
		"blocked.example.com": {{IP: net.ParseIP("203.0.113.10")}},
	}}
	client := fetch.New(fetch.Config{Timeout: time.Second, MaxBodyBytes: 1024})
	runner := &StageRunner{Deps: StageDeps{
		Config: cfg, Sigs: &signatures.Sets{}, Fetch: client, Resolver: resolver,
	}}
	progress := Progress{Store: db, RunID: runID}
	if err := runner.stageIP(ctx, db, Domain("example.com"), runID, progress, matcher); err != nil {
		t.Fatal(err)
	}
	rows, err := db.ListSubdomains(ctx, "", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].Resolution != "out-of-scope" || len(rows[0].IPs) != 0 {
		t.Fatalf("excluded resolved host was stored: %+v", rows)
	}
	records, err := db.ListIPRecords(ctx, "", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 0 {
		t.Fatalf("excluded address was attributed: %+v", records)
	}
	decisions, err := runner.stageGate(ctx, db, progress, matcher, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	if len(decisions) != 1 || decisions[0].Action != gate.ActionOutOfScope {
		t.Fatalf("excluded resolved host decision = %+v, want out_of_scope", decisions)
	}
}

func TestStageIPProgressStaysInHostnames(t *testing.T) {
	cfg, err := config.LoadDefault()
	if err != nil {
		t.Fatal(err)
	}
	db, runID := newSummaryTestDB(t)
	ctx := context.Background()
	for _, host := range []string{"a.example.com", "b.example.com"} {
		if err := db.UpsertSubdomain(ctx, host, []string{"test"}, time.Now(), runID); err != nil {
			t.Fatal(err)
		}
	}
	matcher, err := scope.Parse(nil, nil, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	private := net.IPAddr{IP: net.ParseIP("10.0.0.7")}
	resolver := mapResolver{hosts: map[string][]net.IPAddr{
		"a.example.com": {private},
		"b.example.com": {private},
	}}
	client := fetch.New(fetch.Config{Timeout: time.Second, MaxBodyBytes: 1024})
	runner := &StageRunner{Deps: StageDeps{
		Config: cfg, Sigs: &signatures.Sets{}, Fetch: client, Resolver: resolver,
	}}
	progress := Progress{Store: db, RunID: runID}
	if err := runner.stageIP(ctx, db, Domain("example.com"), runID, progress, matcher); err != nil {
		t.Fatal(err)
	}
	run, err := db.RunByID(ctx, runID)
	if err != nil {
		t.Fatal(err)
	}
	if run.Stage != "ip" || run.Total != 2 || run.Done != 2 {
		t.Fatalf("ip progress = %s %d/%d, want ip 2/2 in hostnames", run.Stage, run.Done, run.Total)
	}
}
