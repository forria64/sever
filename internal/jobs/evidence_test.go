package jobs

import (
	"context"
	"log/slog"
	"testing"
	"time"

	"github.com/forria/sever/internal/config"
	"github.com/forria/sever/internal/scope"
	"github.com/forria/sever/internal/signatures"
	"github.com/forria/sever/internal/store"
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

func TestRefreshHostTagsDerivesAndUpserts(t *testing.T) {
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
	if !got["api"] || !got["staging"] {
		t.Fatalf("tags = %+v, want api and staging", tags)
	}
}
