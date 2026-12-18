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
);`); err != nil {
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
}
