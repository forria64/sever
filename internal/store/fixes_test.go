package store

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSanitizeDomainRejectsDotSegments(t *testing.T) {
	dir := t.TempDir()
	st, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	db, err := st.Open(context.Background(), "example.com")
	if err != nil {
		t.Fatal(err)
	}
	_ = db.Close()
	if err := st.Delete(".."); err == nil {
		t.Fatal("Delete(\"..\") must be refused")
	}
	if _, err := os.Stat(filepath.Join(dir, "example.com", "target.db")); err != nil {
		t.Fatalf("target database was removed by a rejected delete: %v", err)
	}
	if _, err := st.Open(context.Background(), ".."); err == nil {
		t.Fatal("Open(\"..\") must be refused")
	}
	if _, err := os.Stat(filepath.Join(dir, "target.db")); !os.IsNotExist(err) {
		t.Fatalf("Open(\"..\") created a database in the targets root: %v", err)
	}
}

func TestSchemaDuplicateVersionRowsFailClosed(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "target.db")
	raw, err := sql.Open("sqlite", "file:"+dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = raw.Close() }()
	if _, err := raw.Exec(`CREATE TABLE schema_version (version INTEGER NOT NULL);
		INSERT INTO schema_version (version) VALUES (7), (7)`); err != nil {
		t.Fatal(err)
	}
	err = verifySchemaVersion(context.Background(), raw)
	if err == nil || !strings.Contains(err.Error(), "2 rows") {
		t.Fatalf("duplicate schema_version rows error = %v, want row-count refusal", err)
	}
}

func TestLogPhaseScoutStaysScout(t *testing.T) {
	if LogPhaseScout != "scout" {
		t.Fatalf("LogPhaseScout = %q, want scout", LogPhaseScout)
	}
	if !validAgentLogPhase("scout") || validAgentLogPhase("discovery") {
		t.Fatal("agent phase vocabulary must accept scout and reject discovery")
	}
	db := openTestDB(t)
	ctx := context.Background()
	runID, err := db.StartRun(ctx, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AddLogEvent(ctx, runID, time.Now(), "discovery", "info", "example.com", "seed", "detail"); err != nil {
		t.Fatal(err)
	}
	events, _, err := db.ListLogEvents(ctx, LogFilter{Source: LogSourceServer, Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 || events[0].Phase != "scout" {
		t.Fatalf("server log phase = %+v, want scout", events)
	}
}

func TestLogLimitsOverrideStoreDefaults(t *testing.T) {
	dir := t.TempDir()
	st, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetLogLimits(LogLimits{
		MaxEntryBytes:      4096,
		MaxAgentEventChars: 10,
		MaxRefs:            2,
		MaxRefBytes:        32,
	}); err != nil {
		t.Fatal(err)
	}
	db, err := st.Open(context.Background(), "example.com")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	_, err = db.AppendLogEvent(context.Background(), LogAppend{
		Source: LogSourceAgent, TS: time.Now(), Phase: LogPhaseScout,
		Target: "example.com", Event: strings.Repeat("x", 11),
		Observed: "detail", Scope: LogScopeInScope,
	})
	if err == nil {
		t.Fatal("configured agent event cap was not enforced")
	}
}

func TestBlobReplacementCountsReclaimedOldBlob(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	first := []byte("1234567890")
	second := []byte("abcdef")
	if stored, err := db.StoreBundle(ctx, Bundle{
		URL: "https://example.com/app.js", BundleHost: "example.com", StatusCode: 200,
	}, first, true, int64(len(first)), 1); err != nil || !stored {
		t.Fatalf("first StoreBundle = %v, %v", stored, err)
	}
	stored, err := db.StoreBundle(ctx, Bundle{
		URL: "https://example.com/app.js", BundleHost: "example.com", StatusCode: 200,
	}, second, true, int64(len(first)), 2)
	if err != nil || !stored {
		t.Fatalf("replacement StoreBundle = %v, %v", stored, err)
	}
	if _, err := os.Stat(filepath.Join(db.blobsDir, HashBlob(first))); !os.IsNotExist(err) {
		t.Fatalf("old blob survived replacement: %v", err)
	}
	if _, err := os.Stat(filepath.Join(db.blobsDir, HashBlob(second))); err != nil {
		t.Fatalf("new blob missing: %v", err)
	}
}

func TestDNSChangeStampReportsDelta(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	if err := db.UpsertDNS(ctx, "example.com", "A", "192.0.2.1", 60, 1); err != nil {
		t.Fatal(err)
	}
	if err := db.UpsertDNS(ctx, "example.com", "A", "192.0.2.1", 120, 2); err != nil {
		t.Fatal(err)
	}
	rows, err := db.ListDelta(ctx, 2, "dns_changed", "", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || !strings.Contains(rows[0].Key, "192.0.2.1") {
		t.Fatalf("dns_changed rows = %+v", rows)
	}
}
