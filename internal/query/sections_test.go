package query

import (
	"context"
	"testing"
	"time"

	"github.com/forria64/sever/internal/store"
)

func testTarget(t *testing.T) (*Target, *store.DB) {
	t.Helper()
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatalf("store.New: %v", err)
	}
	configureTestLogLimits(t, st)
	writer, err := st.Open(context.Background(), "example.com")
	if err != nil {
		t.Fatalf("open writer: %v", err)
	}
	target, err := New(st, Options{
		DefaultViewLimit:  10,
		DefaultLogTail:    10,
		MaxSectionRecords: 20,
	}).OpenReadOnly(context.Background(), "example.com")
	if err != nil {
		_ = writer.Close()
		t.Fatalf("open target: %v", err)
	}
	t.Cleanup(func() {
		_ = writer.Close()
		_ = target.Close()
	})
	return target, writer
}

func TestViewLimitDefaultsAndClamps(t *testing.T) {
	target, _ := testTarget(t)
	if got := target.viewLimit(0); got != 10 {
		t.Fatalf("default limit = %d, want 10", got)
	}
	if got := target.viewLimit(5); got != 5 {
		t.Fatalf("explicit limit = %d, want 5", got)
	}
	if got := target.viewLimit(500); got != 20 {
		t.Fatalf("clamped limit = %d, want 20", got)
	}
}

func TestLogsQueryHonorsLimitUpToSharedCap(t *testing.T) {
	target, writer := testTarget(t)
	ctx := context.Background()
	for i := 0; i < 16; i++ {
		if _, err := writer.AddAgentLogEvent(ctx, time.Now().Add(time.Duration(i)*time.Second),
			store.AgentLogAppend{
				Phase: store.LogPhaseTest, Target: "example.com", Event: "probe",
				Observed: "200", Scope: store.LogScopeInScope,
			}); err != nil {
			t.Fatalf("seed log %d: %v", i, err)
		}
	}
	view, err := target.LogsQuery(ctx, LogQuery{Limit: 15})
	if err != nil {
		t.Fatalf("LogsQuery: %v", err)
	}
	if len(view.Events) != 15 {
		t.Fatalf("entries = %d, want 15", len(view.Events))
	}
	if !view.Truncated {
		t.Fatal("page with remaining rows must be marked truncated")
	}
	capped, err := target.LogsQuery(ctx, LogQuery{Limit: 500})
	if err != nil {
		t.Fatalf("LogsQuery capped: %v", err)
	}
	if len(capped.Events) != 16 {
		t.Fatalf("capped entries = %d, want 16", len(capped.Events))
	}
}

func TestSummaryViewSurfacesLatestRunFailure(t *testing.T) {
	target, _ := testTarget(t)
	if err := target.closeForTest(); err != nil {
		t.Fatalf("close target db: %v", err)
	}
	if _, err := target.SummaryView(context.Background()); err == nil {
		t.Fatal("SummaryView must surface latest-run storage failure")
	}
}
