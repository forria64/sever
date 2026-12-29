package query

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/forria64/sever/internal/store"
)

func validityTime() time.Time {
	return time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
}

// closeForTest closes the target database so summary count errors can be
// exercised without a second fixture.
func (t *Target) closeForTest() error {
	return t.Close()
}

func TestLogsDefaultsPagingAndFilters(t *testing.T) {
	target, writer := testTarget(t)
	ctx := context.Background()
	runID, err := writer.StartRun(ctx, validityTime())
	if err != nil {
		t.Fatalf("StartRun: %v", err)
	}
	base := validityTime()
	events := []struct {
		stage, level, host, event, detail string
		offset                            time.Duration
	}{
		{"discovery", "info", "a.example.com", "first", "one", 0},
		{"surface", "warn", "b.example.com", "second", "two", time.Minute},
		{"surface", "error", "b.example.com", "third", "three", 2 * time.Minute},
	}
	for _, event := range events {
		if err := writer.AddLogEvent(ctx, runID, base.Add(event.offset),
			event.stage, event.level, event.host, event.event, event.detail); err != nil {
			t.Fatalf("AddLogEvent: %v", err)
		}
	}

	page, err := target.LogsQuery(ctx, LogQuery{Limit: 2})
	if err != nil {
		t.Fatalf("Logs default: %v", err)
	}
	if len(page.Events) != 2 {
		t.Fatalf("first page len = %d, want 2", len(page.Events))
	}
	if page.NextCursor == nil {
		t.Fatal("first page missing next cursor")
	}
	if !strings.HasSuffix(page.Events[0].Event, "third") ||
		!strings.HasSuffix(page.Events[1].Event, "second") {
		t.Fatalf("logs not recent-first: %+v", page.Events)
	}
	next, err := target.LogsQuery(ctx, LogQuery{Limit: 2, Cursor: *page.NextCursor})
	if err != nil {
		t.Fatalf("Logs second page: %v", err)
	}
	if len(next.Events) != 1 || !strings.HasSuffix(next.Events[0].Event, "first") {
		t.Fatalf("second page rows = %+v", next.Events)
	}
	if next.NextCursor != nil {
		t.Fatalf("second page unexpectedly has cursor %d", *next.NextCursor)
	}

	filtered, err := target.LogsQuery(ctx, LogQuery{Limit: 10, Query: "[surface] [warn]"})
	if err != nil {
		t.Fatalf("Logs filtered: %v", err)
	}
	if len(filtered.Events) != 1 || !strings.HasSuffix(filtered.Events[0].Event, "second") {
		t.Fatalf("filtered rows = %+v", filtered.Events)
	}
	query, err := target.LogsQuery(ctx, LogQuery{Limit: 10, Query: "three"})
	if err != nil {
		t.Fatalf("Logs query: %v", err)
	}
	if len(query.Events) != 1 || !strings.HasSuffix(query.Events[0].Event, "third") {
		t.Fatalf("query rows = %+v", query.Events)
	}
	all, err := target.LogsQuery(ctx, LogQuery{Limit: 10, AllRuns: true, Source: store.LogSourceServer})
	if err != nil {
		t.Fatalf("Logs all runs: %v", err)
	}
	if len(all.Events) != 3 {
		t.Fatalf("all-runs server rows = %d, want 3", len(all.Events))
	}
	window, err := target.LogsQuery(ctx, LogQuery{
		Limit: 10,
		Since: base.Add(30 * time.Second),
		Until: base.Add(90 * time.Second),
	})
	if err != nil {
		t.Fatalf("Logs time window: %v", err)
	}
	if len(window.Events) != 1 || !strings.HasSuffix(window.Events[0].Event, "second") {
		t.Fatalf("window rows = %+v", window.Events)
	}
}

func TestLogsStoredTargetWithoutRunsAndNegativeLimit(t *testing.T) {
	target, _ := testTarget(t)
	page, err := target.LogsQuery(context.Background(), LogQuery{})
	if err != nil {
		t.Fatalf("Logs no runs: %v", err)
	}
	if len(page.Events) != 0 || page.NextCursor != nil {
		t.Fatalf("unexpected page for empty target: %+v", page)
	}
	if _, err := target.LogsQuery(context.Background(), LogQuery{Limit: -1}); err == nil {
		t.Fatal("negative limit must error")
	}
}

func TestRunsReturnsNewestFirst(t *testing.T) {
	target, writer := testTarget(t)
	ctx := context.Background()
	first, err := writer.StartRun(ctx, validityTime())
	if err != nil {
		t.Fatalf("StartRun first: %v", err)
	}
	second, err := writer.StartRun(ctx, validityTime().Add(time.Hour))
	if err != nil {
		t.Fatalf("StartRun second: %v", err)
	}
	runs, err := target.Runs(ctx, 0)
	if err != nil {
		t.Fatalf("Runs: %v", err)
	}
	if len(runs) != 2 || runs[0].ID != second || runs[1].ID != first {
		t.Fatalf("runs = %+v, want newest first %d then %d", runs, second, first)
	}
}
