package store

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"

	_ "modernc.org/sqlite"
)

func TestMigrationAddsEvidenceColumnsToExistingDB(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "example.com.db")
	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`
CREATE TABLE pages (
  hostname TEXT NOT NULL,
  url TEXT PRIMARY KEY,
  status_code INTEGER NOT NULL DEFAULT 0,
  title TEXT NOT NULL DEFAULT '',
  content_type TEXT NOT NULL DEFAULT '',
  tech TEXT NOT NULL DEFAULT '',
  body_hash TEXT NOT NULL DEFAULT '',
  missing_security_headers TEXT NOT NULL DEFAULT '',
  cookie_issues TEXT NOT NULL DEFAULT '',
  private_range INTEGER NOT NULL DEFAULT 0,
  error TEXT NOT NULL DEFAULT '',
  first_run_id INTEGER NOT NULL DEFAULT 0,
  last_changed_run_id INTEGER NOT NULL DEFAULT 0
);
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
CREATE TABLE js_bundles (
  url TEXT PRIMARY KEY,
  bundle_host TEXT NOT NULL,
  status_code INTEGER NOT NULL DEFAULT 0,
  bundler TEXT NOT NULL DEFAULT '',
  body_hash TEXT NOT NULL DEFAULT '',
  error TEXT NOT NULL DEFAULT '',
  first_run_id INTEGER NOT NULL DEFAULT 0,
  last_changed_run_id INTEGER NOT NULL DEFAULT 0
);
INSERT INTO js_bundles (url, bundle_host, status_code, body_hash)
VALUES ('https://example.com/app.js', 'example.com', 200, 'oldhash');
CREATE TABLE js_source_maps (
  bundle_url TEXT PRIMARY KEY,
  map_url TEXT NOT NULL DEFAULT '',
  status_code INTEGER NOT NULL DEFAULT 0,
  source_count INTEGER NOT NULL DEFAULT 0,
  secret_labels TEXT NOT NULL DEFAULT '',
  error TEXT NOT NULL DEFAULT ''
);
INSERT INTO js_source_maps (bundle_url, map_url, status_code)
VALUES ('https://example.com/app.js', 'https://example.com/app.js.map', 200);
CREATE TABLE log_events (
  event_id INTEGER PRIMARY KEY AUTOINCREMENT,
  run_id INTEGER NOT NULL,
  ts TEXT NOT NULL,
  stage TEXT NOT NULL,
  level TEXT NOT NULL,
  host TEXT NOT NULL DEFAULT '',
  event TEXT NOT NULL,
  detail TEXT NOT NULL DEFAULT ''
);
INSERT INTO log_events (run_id, ts, stage, level, host, event, detail)
VALUES (1, '2026-12-26T12:00:00Z', 'scout', 'info', 'example.com', 'legacy', 'old');`); err != nil {
		raw.Close()
		t.Fatal(err)
	}
	raw.Close()

	st, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	db, err := st.Open(context.Background(), "example.com")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.SetSubdomainResolution(context.Background(), "example.com", "resolves"); err != nil {
		t.Fatalf("resolution column missing after migration: %v", err)
	}
	if _, err := db.ListSpecs(context.Background(), "", 10); err != nil {
		t.Fatalf("evidence table missing after migration: %v", err)
	}
	for _, table := range []string{"js_bundles", "js_source_maps"} {
		for _, column := range []string{"blob_hash", "size_bytes"} {
			var count int
			if err := db.db.QueryRow(
				`SELECT COUNT(*) FROM pragma_table_info(?) WHERE name = ?`,
				table, column).Scan(&count); err != nil {
				t.Fatalf("read column %s.%s: %v", table, column, err)
			}
			if count != 1 {
				t.Fatalf("column %s.%s missing after migration", table, column)
			}
		}
	}
	bundles, err := db.ListBundles(context.Background(), "", 10)
	if err != nil || len(bundles) != 1 {
		t.Fatalf("legacy bundle row lost: %+v, %v", bundles, err)
	}
	if bundles[0].URL != "https://example.com/app.js" || bundles[0].BodyHash != "oldhash" ||
		bundles[0].BlobHash != "" || bundles[0].SizeBytes != 0 {
		t.Fatalf("migrated bundle row wrong: %+v", bundles[0])
	}
	maps, err := db.ListSourceMaps(context.Background(), 10)
	if err != nil || len(maps) != 1 {
		t.Fatalf("legacy source map row lost: %+v, %v", maps, err)
	}
	if maps[0].MapURL != "https://example.com/app.js.map" || maps[0].BlobHash != "" ||
		maps[0].SizeBytes != 0 {
		t.Fatalf("migrated source map row wrong: %+v", maps[0])
	}
	events, more, err := db.ListLogEvents(context.Background(), LogFilter{Limit: 10})
	if err != nil || more {
		t.Fatalf("ListLogEvents: %v (more=%v)", err, more)
	}
	if len(events) != 1 || events[0].Source != LogSourceServer ||
		events[0].Event != "legacy" || events[0].Phase != "" ||
		events[0].Scope != "" || len(events[0].Refs) != 0 {
		t.Fatalf("migrated log event wrong: %+v", events)
	}
	if err := db.SetResearcherHeaders(context.Background(),
		[]ResearcherHeader{{Name: "X-Migrated", Value: "yes"}}, 1); err != nil {
		t.Fatalf("researcher_headers table missing after migration: %v", err)
	}
	headers, err := db.ListAllResearcherHeaders(context.Background())
	if err != nil {
		t.Fatalf("ListAllResearcherHeaders after migration: %v", err)
	}
	if len(headers) != 1 || headers[0].Name != "X-Migrated" || headers[0].Value != "yes" {
		t.Fatalf("migrated researcher headers wrong: %+v", headers)
	}
}
