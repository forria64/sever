package store

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"testing"

	_ "modernc.org/sqlite"
)

func TestSchemaFreshOpenStampsVersionAndColumns(t *testing.T) {
	dir := t.TempDir()
	st, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	db, err := st.Open(context.Background(), "example.com")
	if err != nil {
		t.Fatalf("fresh open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	var version int
	if err := db.db.QueryRow(`SELECT version FROM schema_version`).Scan(&version); err != nil {
		t.Fatalf("schema_version missing: %v", err)
	}
	if version != 8 {
		t.Fatalf("schema version = %d, want 8", version)
	}
	// Post-release columns are part of the embedded CREATE TABLE now.
	for _, column := range []struct {
		table string
		name  string
	}{
		{"subdomains", "resolution"},
		{"pages", "denial_shape"},
		{"pulse_results", "previous_classification"},
		{"pulse_results", "first_checked_run_id"},
		{"js_bundles", "blob_hash"},
		{"log_events", "source"},
	} {
		var count int
		if err := db.db.QueryRow(
			`SELECT COUNT(*) FROM pragma_table_info(?) WHERE name = ?`,
			column.table, column.name).Scan(&count); err != nil {
			t.Fatalf("read column %s.%s: %v", column.table, column.name, err)
		}
		if count != 1 {
			t.Fatalf("embedded schema missing %s.%s", column.table, column.name)
		}
	}
	// Reopen works idempotently: schemaSQL is CREATE IF NOT EXISTS.
	if err := db.Close(); err != nil {
		t.Fatalf("close first open: %v", err)
	}
	db2, err := st.Open(context.Background(), "example.com")
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	t.Cleanup(func() { _ = db2.Close() })
}

func TestSchemaVersionNewerFailsClosed(t *testing.T) {
	dir := t.TempDir()
	st, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(dir, "example.com", "target.db")
	if err := os.MkdirAll(filepath.Dir(dbPath), 0o755); err != nil {
		t.Fatal(err)
	}
	raw, err := sql.Open("sqlite", "file:"+dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(
		`CREATE TABLE schema_version (version INTEGER NOT NULL);
		 INSERT INTO schema_version (version) VALUES (?)`, schemaVersion+1); err != nil {
		raw.Close()
		t.Fatal(err)
	}
	raw.Close()
	if _, err := st.Open(context.Background(), "example.com"); err == nil {
		t.Fatal("newer schema must fail closed")
	} else if !contains(err.Error(), "newer") {
		t.Fatalf("wrong error: %v", err)
	}
}

func TestMigrationFromVersion6Shapes(t *testing.T) {
	dir := t.TempDir()
	st, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(dir, "example.com", "target.db")
	if err := os.MkdirAll(filepath.Dir(dbPath), 0o755); err != nil {
		t.Fatal(err)
	}
	raw, err := sql.Open("sqlite", "file:"+dbPath)
	if err != nil {
		t.Fatal(err)
	}
	v6Schema := `
CREATE TABLE schema_version (version INTEGER NOT NULL);
INSERT INTO schema_version (version) VALUES (6);
CREATE TABLE subdomains (
	hostname TEXT PRIMARY KEY,
	sources TEXT NOT NULL,
	ips TEXT NOT NULL DEFAULT '',
	gate_class TEXT NOT NULL DEFAULT '',
	gate_signal TEXT NOT NULL DEFAULT '',
	first_seen TEXT NOT NULL,
	first_run_id INTEGER NOT NULL DEFAULT 0,
	live_run_id INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE urls (
	url TEXT PRIMARY KEY,
	sources TEXT NOT NULL
);
CREATE TABLE scope (
	entry TEXT PRIMARY KEY,
	kind TEXT NOT NULL,
	mode TEXT NOT NULL DEFAULT 'include',
	set_run_id INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE log_events (
	event_id INTEGER PRIMARY KEY AUTOINCREMENT,
	run_id INTEGER NOT NULL,
	ts TEXT NOT NULL,
	stage TEXT NOT NULL,
	level TEXT NOT NULL,
	host TEXT NOT NULL DEFAULT '',
	event TEXT NOT NULL,
	detail TEXT NOT NULL DEFAULT '',
	source TEXT NOT NULL DEFAULT 'server',
	phase TEXT NOT NULL DEFAULT '',
	scope TEXT NOT NULL DEFAULT '',
	refs TEXT NOT NULL DEFAULT ''
);
CREATE TABLE forms (
	page_url TEXT NOT NULL,
	action TEXT NOT NULL DEFAULT '',
	method TEXT NOT NULL DEFAULT '',
	enctype TEXT NOT NULL DEFAULT '',
	fields TEXT NOT NULL DEFAULT '',
	first_run_id INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE js_source_maps (
	bundle_url TEXT NOT NULL,
	map_url TEXT NOT NULL DEFAULT '',
	status_code INTEGER NOT NULL DEFAULT 200,
	source_count INTEGER NOT NULL DEFAULT 0,
	secret_labels TEXT NOT NULL DEFAULT '',
	error TEXT NOT NULL DEFAULT '',
	first_run_id INTEGER NOT NULL DEFAULT 0
);
INSERT INTO subdomains (hostname, sources, ips, first_seen, first_run_id, live_run_id)
	VALUES ('api.example.com', 'crt.sh', '10.0.0.1|10.0.0.2', '2026-12-26T12:00:00Z', 2, 3);
INSERT INTO urls (url, sources) VALUES ('https://api.example.com/a', 'crt.sh');
INSERT INTO forms (page_url, action, first_run_id)
	VALUES ('https://api.example.com/login', '/login', 2);
INSERT INTO js_source_maps (bundle_url, map_url, first_run_id)
	VALUES ('https://api.example.com/app.js', 'https://api.example.com/app.js.map', 2);
INSERT INTO scope (entry, kind, mode) VALUES ('evil.example.com', 'exact', 'exclude');
INSERT INTO log_events (run_id, ts, stage, level, host, event, detail)
	VALUES (1, '2026-12-26T12:00:00Z', 'Surface', 'WARN', 'api.example.com', 'crawl failed', 'timeout');
INSERT INTO log_events (run_id, ts, stage, level, host, event, detail, source, phase, scope, refs)
	VALUES (0, '2026-12-26T12:01:00Z', '', '', 'evil.example.com', 'probed', '500', 'agent', 'test', '', '[]');
`
	if _, err := raw.Exec(v6Schema); err != nil {
		raw.Close()
		t.Fatal(err)
	}
	raw.Close()
	db, err := st.Open(context.Background(), "example.com")
	if err != nil {
		t.Fatalf("migrating v6 database: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	var version, rows int
	if err := db.db.QueryRow(`SELECT version FROM schema_version`).Scan(&version); err != nil {
		t.Fatal(err)
	}
	if version != 8 {
		t.Fatalf("schema version = %d, want 8", version)
	}
	if err := db.db.QueryRow(`SELECT COUNT(*) FROM schema_version`).Scan(&rows); err != nil || rows != 1 {
		t.Fatalf("schema_version rows = %d, err %v", rows, err)
	}
	var urlHost string
	if err := db.db.QueryRow(`SELECT hostname FROM urls WHERE url = 'https://api.example.com/a'`).
		Scan(&urlHost); err != nil {
		t.Fatalf("urls.hostname missing: %v", err)
	}
	if urlHost != "api.example.com" {
		t.Fatalf("backfilled url hostname = %q", urlHost)
	}
	var hostCount int
	if err := db.db.QueryRow(
		`SELECT COUNT(*) FROM host_ips WHERE hostname = 'api.example.com'`).Scan(&hostCount); err != nil {
		t.Fatalf("host_ips missing: %v", err)
	}
	if hostCount != 2 {
		t.Fatalf("host_ips rows = %d, want 2", hostCount)
	}
	var formHost, mapHost string
	var formChanged, mapChanged int64
	if err := db.db.QueryRow(
		`SELECT hostname, last_changed_run_id FROM forms WHERE page_url = 'https://api.example.com/login'`).
		Scan(&formHost, &formChanged); err != nil {
		t.Fatalf("forms migration: %v", err)
	}
	if err := db.db.QueryRow(
		`SELECT hostname, last_changed_run_id FROM js_source_maps WHERE bundle_url = 'https://api.example.com/app.js'`).
		Scan(&mapHost, &mapChanged); err != nil {
		t.Fatalf("js_source_maps migration: %v", err)
	}
	if formHost != "api.example.com" || formChanged != 2 || mapHost != "api.example.com" || mapChanged != 2 {
		t.Fatalf("migrated shape backfill = forms %q/%d maps %q/%d", formHost, formChanged, mapHost, mapChanged)
	}
	var firstRun, changedRun int64
	if err := db.db.QueryRow(
		`SELECT first_run_id, last_changed_run_id FROM host_ips
		 WHERE hostname = 'api.example.com' AND ip = '10.0.0.1'`).
		Scan(&firstRun, &changedRun); err != nil {
		t.Fatal(err)
	}
	if firstRun != 2 || changedRun != 3 {
		t.Fatalf("host_ips stamps = %d/%d, want 2/3", firstRun, changedRun)
	}
	if ok, err := columnExists(context.Background(), db.db, "log_events", "stage"); err != nil || ok {
		t.Fatalf("log_events.stage still present: ok=%v err=%v", ok, err)
	}
	events, _, err := db.ListLogEvents(context.Background(), LogFilter{Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 2 {
		t.Fatalf("migrated log events = %d, want 2", len(events))
	}
	if events[1].Source != LogSourceServer ||
		events[1].Phase != LogPhaseScout ||
		events[1].Scope != LogScopeInScope ||
		events[1].Event != "[run 1] [surface] [warn] crawl failed" {
		t.Fatalf("migrated server event = %+v", events[1])
	}
	if events[0].Source != LogSourceAgent ||
		events[0].Phase != LogPhaseTest ||
		events[0].Scope != LogScopeOutOfScope ||
		events[0].Event != "probed" {
		t.Fatalf("migrated agent event = %+v", events[0])
	}
	if events[1].Refs == nil || len(events[1].Refs) != 0 {
		t.Fatalf("migrated empty refs = %#v, want non-nil empty slice", events[1].Refs)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	db2, err := st.Open(context.Background(), "example.com")
	if err != nil {
		t.Fatalf("reopen migrated database: %v", err)
	}
	_ = db2.Close()
}

func TestOpenReadOnlyRefusesMutationPaths(t *testing.T) {
	dir := t.TempDir()
	st, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	db, err := st.Open(context.Background(), "example.com")
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	targetDir := filepath.Join(dir, "example.com")
	legacyPath := filepath.Join(targetDir, "marker.db")
	if err := os.Rename(filepath.Join(targetDir, "target.db"), legacyPath); err != nil {
		t.Fatal(err)
	}
	if _, err := st.OpenReadOnly(context.Background(), "example.com"); err == nil {
		t.Fatal("OpenReadOnly must not move a legacy flat database")
	}
	if _, err := os.Stat(legacyPath); err != nil {
		t.Fatalf("legacy database was moved by read-only open: %v", err)
	}
	if err := os.Rename(legacyPath, filepath.Join(targetDir, "target.db")); err != nil {
		t.Fatal(err)
	}
	ro, err := st.OpenReadOnly(context.Background(), "example.com")
	if err != nil {
		t.Fatalf("OpenReadOnly: %v", err)
	}
	t.Cleanup(func() { _ = ro.Close() })
	if _, err := ro.db.Exec(`CREATE TABLE writes_should_fail (value TEXT)`); err == nil {
		t.Fatal("read-only handle accepted a write")
	}
}

func contains(value, substring string) bool {
	return len(substring) == 0 || (len(value) >= len(substring) &&
		(value == substring || indexOf(value, substring) >= 0))
}

func indexOf(value, substring string) int {
	for i := 0; i+len(substring) <= len(value); i++ {
		if value[i:i+len(substring)] == substring {
			return i
		}
	}
	return -1
}
