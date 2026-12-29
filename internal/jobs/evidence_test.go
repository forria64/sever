package jobs

import (
	"context"
	"log/slog"
	"slices"
	"testing"
	"time"

	"github.com/forria64/sever/internal/config"
	"github.com/forria64/sever/internal/gate"
	"github.com/forria64/sever/internal/scope"
	"github.com/forria64/sever/internal/signatures"
	"github.com/forria64/sever/internal/stagekit"
	"github.com/forria64/sever/internal/store"
)

func evidenceTestRunner(t *testing.T) (*StageRunner, *store.DB) {
	t.Helper()
	cfg, err := config.LoadDefault()
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.New(t.TempDir())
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
		Config: cfg,
		Sigs: &signatures.Sets{HostTags: []signatures.HostTag{
			{Name: "staging", HostTokens: []string{"staging"}},
			{Name: "api", HostTokens: []string{"api"}},
		}},
		Logger: slog.Default(),
	}}
	return runner, db
}

func TestSeedScopeHosts(t *testing.T) {
	runner, db := evidenceTestRunner(t)
	ctx := context.Background()
	matcher, err := scope.Parse([]string{"api.example.com"}, nil, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	runID, err := db.StartRun(ctx, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	progress := Progress{Store: db, RunID: runID, Logger: slog.Default()}
	if err := runner.seedScopeHosts(ctx, db, matcher, "example.com", runID, progress); err != nil {
		t.Fatal(err)
	}
	rows, err := db.ListSubdomains(ctx, "", 10)
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]bool{}
	for _, row := range rows {
		found[row.Hostname] = true
	}
	if !found["api.example.com"] || found["example.com"] {
		t.Fatalf("seed rows = %+v; want api.example.com without apex", rows)
	}
}

func TestRefreshHostTagsDerivesCurrentState(t *testing.T) {
	runner, db := evidenceTestRunner(t)
	ctx := context.Background()
	runID, err := db.StartRun(ctx, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := db.UpsertSubdomain(ctx, "api-staging.example.com", []string{"enum"}, time.Now(), runID); err != nil {
		t.Fatal(err)
	}
	if err := runner.refreshHostTags(ctx, db, runID); err != nil {
		t.Fatal(err)
	}
	tags, err := db.ListHostTags(ctx, "api-staging.example.com", 10)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, tag := range tags {
		got[tag.Tag] = true
	}
	if len(tags) != 2 || !got["api"] || !got["staging"] {
		t.Fatalf("tags = %+v, want exactly api and staging", tags)
	}
}

// TestRefreshHostTagsRemovesStaleTags pins the current-state seam: a
// tag that no longer derives from the evidence is removed from the
// target DB on the next refresh.
func TestRefreshHostTagsRemovesStaleTags(t *testing.T) {
	runner, db := evidenceTestRunner(t)
	ctx := context.Background()
	runID, err := db.StartRun(ctx, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := db.UpsertSubdomain(ctx, "app.example.com", []string{"enum"}, time.Now(), runID); err != nil {
		t.Fatal(err)
	}
	if err := db.UpsertHostTag(ctx, store.HostTagRow{
		Hostname: "app.example.com", Tag: "upload", Source: "path",
	}, runID); err != nil {
		t.Fatal(err)
	}
	if err := runner.refreshHostTags(ctx, db, runID); err != nil {
		t.Fatal(err)
	}
	tags, err := db.ListHostTags(ctx, "app.example.com", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(tags) != 0 {
		t.Fatalf("stale tag refresh left rows: %+v", tags)
	}
}

func TestRefreshHostTagsIncludesEnumPaths(t *testing.T) {
	runner, db := evidenceTestRunner(t)
	runner.Deps.Sigs = &signatures.Sets{HostTags: []signatures.HostTag{
		{Name: "admin", PathTokens: []string{"admin"}},
	}}
	ctx := context.Background()
	runID, err := db.StartRun(ctx, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := db.UpsertSubdomain(ctx, "app.example.com", []string{"enum"}, time.Now(), runID); err != nil {
		t.Fatal(err)
	}
	if err := db.UpsertEnumPath(ctx, store.EnumPath{
		Hostname: "app.example.com", Path: "/admin", URL: "https://app.example.com/admin",
		Kind: "content", StatusCode: 200,
	}, runID); err != nil {
		t.Fatal(err)
	}
	if err := runner.refreshHostTags(ctx, db, runID); err != nil {
		t.Fatal(err)
	}
	tags, err := db.ListHostTags(ctx, "app.example.com", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(tags) != 1 || tags[0].Tag != "admin" {
		t.Fatalf("tags = %+v, want admin from the enum path", tags)
	}
}

func TestPrioritizedProbeHostsOrdersTaggedAndDropsDormant(t *testing.T) {
	_, db := evidenceTestRunner(t)
	ctx := context.Background()
	runID, err := db.StartRun(ctx, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	hosts := []string{"zeta.example.com", "alpha.example.com", "tagged.example.com", "dead.example.com"}
	for _, host := range hosts {
		if err := db.UpsertSubdomain(ctx, host, []string{"enum"}, time.Now(), runID); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.UpsertHostTag(ctx, store.HostTagRow{
		Hostname: "tagged.example.com", Tag: "graphql", Source: "test",
	}, runID); err != nil {
		t.Fatal(err)
	}
	if err := db.MarkSubdomainDormant(ctx, "dead.example.com"); err != nil {
		t.Fatal(err)
	}
	decisions := make([]gate.Decision, 0, len(hosts))
	for _, host := range hosts {
		decisions = append(decisions, gate.Decision{Hostname: host, Action: gate.ActionFull})
	}
	progress := Progress{Store: db, RunID: runID, Logger: slog.Default()}
	got, err := stagekit.PrioritizedProbeHosts(ctx, db, decisions, progress, "enum", "example.com")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"tagged.example.com", "alpha.example.com", "zeta.example.com"}
	if !slices.Equal(got, want) {
		t.Fatalf("hosts = %v, want %v", got, want)
	}
}
