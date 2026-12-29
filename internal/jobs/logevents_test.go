package jobs

import (
	"context"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/forria64/sever/internal/config"
	"github.com/forria64/sever/internal/cve"
	"github.com/forria64/sever/internal/fetch"
	"github.com/forria64/sever/internal/pulse"
	"github.com/forria64/sever/internal/scope"
	"github.com/forria64/sever/internal/signatures"
	"github.com/forria64/sever/internal/stagekit"
	"github.com/forria64/sever/internal/store"
)

func newSummaryTestDB(t *testing.T) (*store.DB, int64) {
	t.Helper()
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
	runID, err := db.StartRun(context.Background(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return db, runID
}

func findServerEvent(t *testing.T, db *store.DB, runID int64, eventName string) store.LogEvent {
	t.Helper()
	events, _, err := db.ListLogEvents(context.Background(),
		store.LogFilter{ServerRunID: &runID, Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	for _, event := range events {
		if strings.HasSuffix(event.Event, eventName) {
			return event
		}
	}
	t.Fatalf("missing event %q in %+v", eventName, events)
	return store.LogEvent{}
}

func TestFormatSortedCounts(t *testing.T) {
	got := stagekit.FormatSortedCounts(map[string]int{"warn": 2, "info": 1})
	if got != "info=1, warn=2" {
		t.Fatalf("formatSortedCounts = %q", got)
	}
}

func TestStageGateLogsSummary(t *testing.T) {
	cfg, err := config.LoadDefault()
	if err != nil {
		t.Fatal(err)
	}
	db, runID := newSummaryTestDB(t)
	ctx := context.Background()
	now := time.Now()
	for _, host := range []string{"www.example.com", "api.example.com"} {
		if err := db.UpsertSubdomain(ctx, host, []string{"test"}, now, runID); err != nil {
			t.Fatal(err)
		}
	}
	matcher, err := scope.Parse(nil, nil, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	runner := &StageRunner{Deps: StageDeps{Config: cfg, Sigs: &signatures.Sets{}}}
	progress := Progress{Store: db, RunID: runID}
	if _, err := runner.stageGate(ctx, db, progress, matcher, "example.com"); err != nil {
		t.Fatal(err)
	}
	event := findServerEvent(t, db, runID, "gate done")
	if !strings.Contains(event.Detail, "2 hosts: ") {
		t.Fatalf("gate summary detail = %q", event.Detail)
	}
}

func TestStageIPEmptyTargetLogsSummary(t *testing.T) {
	cfg, err := config.LoadDefault()
	if err != nil {
		t.Fatal(err)
	}
	db, runID := newSummaryTestDB(t)
	client := fetch.New(fetch.Config{Timeout: time.Second, MaxBodyBytes: 1024})
	runner := &StageRunner{Deps: StageDeps{
		Config: cfg, Sigs: &signatures.Sets{}, Fetch: client,
	}}
	progress := Progress{Store: db, RunID: runID}
	matcher, err := scope.Parse(nil, nil, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	if err := runner.stageIP(context.Background(), db, Domain("example.com"), runID, progress, matcher); err != nil {
		t.Fatal(err)
	}
	event := findServerEvent(t, db, runID, "ip done")
	if event.Detail != "0 addresses, 0 attributed, 0 private, 0 failed, 0 expanded" {
		t.Fatalf("ip summary detail = %q", event.Detail)
	}
}

func TestStagePulseEmptyLogsSummary(t *testing.T) {
	cfg, err := config.LoadDefault()
	if err != nil {
		t.Fatal(err)
	}
	db, runID := newSummaryTestDB(t)
	client := fetch.New(fetch.Config{Timeout: time.Second, MaxBodyBytes: 1024})
	runner := &StageRunner{Deps: StageDeps{
		Config: cfg, Sigs: &signatures.Sets{}, Fetch: client, Logger: slog.Default(),
	}}
	progress := Progress{Store: db, RunID: runID, Logger: slog.Default()}
	if err := pulse.Run(context.Background(), pulse.StageInput{
		DB: db, RunID: runID, Target: "example.com", Progress: progress,
		Fetch: client, Sigs: runner.Deps.Sigs, Logger: slog.Default(),
		Limits: pulse.StageLimits{
			URLsCap:           cfg.Surface.PulseURLsCap,
			HostCap:           cfg.Surface.PulseHostCap,
			UnknownHosts:      cfg.Surface.PulseUnknownHosts,
			RequestsPerSecond: cfg.Surface.PulseRequestsPerSecond,
			Burst:             cfg.Surface.Burst,
			Jitter:            cfg.Surface.PulseJitter,
			MaxWorkers:        cfg.Surface.PulseMaxWorkers,
		},
	}); err != nil {
		t.Fatal(err)
	}
	event := findServerEvent(t, db, runID, "pulse done")
	if !strings.HasPrefix(event.Detail, "0 urls:") {
		t.Fatalf("pulse summary detail = %q", event.Detail)
	}
}

func TestStageCVEEmptyLogsSummary(t *testing.T) {
	cfg, err := config.LoadDefault()
	if err != nil {
		t.Fatal(err)
	}
	db, runID := newSummaryTestDB(t)
	runner := &StageRunner{Deps: StageDeps{
		Config: cfg, Sigs: &signatures.Sets{}, Passer: &cve.Passer{},
	}}
	progress := Progress{Store: db, RunID: runID}
	if err := runner.stageCVE(context.Background(), db, Domain("example.com"), progress, runID); err != nil {
		t.Fatal(err)
	}
	event := findServerEvent(t, db, runID, "cve pass done")
	if event.Detail != "0 products, 0 findings" {
		t.Fatalf("cve summary detail = %q", event.Detail)
	}
}
