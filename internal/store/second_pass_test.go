package store

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSetLogLimitsRejectsPartialOverride(t *testing.T) {
	st, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetLogLimits(LogLimits{MaxEntryBytes: 100}); err == nil {
		t.Fatal("partial log limits must be rejected")
	}
	limits := LogLimits{
		MaxEntryBytes: 1024, MaxAgentEventChars: 10, MaxRefs: 2, MaxRefBytes: 32,
	}
	if err := st.SetLogLimits(limits); err != nil {
		t.Fatalf("valid log limits rejected: %v", err)
	}
	if st.logLimits != limits {
		t.Fatalf("stored log limits = %+v, want %+v", st.logLimits, limits)
	}
}

func TestAppendLogEventRequiresConfiguredLimits(t *testing.T) {
	st, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	db, err := st.Open(context.Background(), "example.com")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if _, err := db.AppendLogEvent(context.Background(), LogAppend{
		Source: LogSourceServer, RunID: 1, Phase: LogPhaseScout,
		Stage: "discovery", Level: "info", Target: "example.com",
		Event: "seed", Scope: LogScopeInScope,
	}); err == nil || !strings.Contains(err.Error(), "log limits") {
		t.Fatalf("unconfigured log limits error = %v, want log limits refusal", err)
	}
}

func TestMigrationFromVersion7AddsV8ColumnsAndBackfillsStamps(t *testing.T) {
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
	v7Schema := `
CREATE TABLE schema_version (version INTEGER NOT NULL);
INSERT INTO schema_version (version) VALUES (7);
CREATE TABLE host_tags (
	hostname TEXT NOT NULL,
	tag TEXT NOT NULL,
	source TEXT NOT NULL,
	first_run_id INTEGER NOT NULL DEFAULT 0,
	PRIMARY KEY (hostname, tag, source)
);
CREATE TABLE params (
	name TEXT NOT NULL,
	location TEXT NOT NULL,
	hostname TEXT NOT NULL DEFAULT '',
	source_url TEXT NOT NULL,
	first_run_id INTEGER NOT NULL DEFAULT 0,
	PRIMARY KEY (name, location, source_url)
);
CREATE TABLE id_shapes (
	shape TEXT NOT NULL,
	prefix TEXT NOT NULL DEFAULT '',
	hostname TEXT NOT NULL DEFAULT '',
	source_url TEXT NOT NULL,
	first_run_id INTEGER NOT NULL DEFAULT 0,
	PRIMARY KEY (shape, prefix, source_url)
);
INSERT INTO host_tags (hostname, tag, source, first_run_id)
	VALUES ('api.example.com', 'api', 'path', 4);
INSERT INTO params (name, location, hostname, source_url, first_run_id)
	VALUES ('q', 'query', 'api.example.com', 'https://api.example.com/search', 4);
INSERT INTO id_shapes (shape, prefix, hostname, source_url, first_run_id)
	VALUES ('uuid', 'id-', 'api.example.com', 'https://api.example.com/users', 4);
`
	if _, err := raw.Exec(v7Schema); err != nil {
		raw.Close()
		t.Fatal(err)
	}
	raw.Close()
	db, err := st.Open(context.Background(), "example.com")
	if err != nil {
		t.Fatalf("migrating v7 database: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	var version int
	if err := db.db.QueryRow(`SELECT version FROM schema_version`).Scan(&version); err != nil {
		t.Fatal(err)
	}
	if version != 8 {
		t.Fatalf("schema version = %d, want 8", version)
	}
	for _, table := range []string{"host_tags", "params", "id_shapes"} {
		var first, changed int64
		//nolint:gosec // fixed test table names.
		query := "SELECT first_run_id, last_changed_run_id FROM " + table + " LIMIT 1"
		if err := db.db.QueryRow(query).Scan(&first, &changed); err != nil {
			t.Fatalf("%s stamps: %v", table, err)
		}
		if first != 4 || changed != 4 {
			t.Fatalf("%s stamps = %d/%d, want 4/4", table, first, changed)
		}
	}
}

func TestMigrateRechecksVersionInsideTransaction(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	if err := migrate(ctx, db.db, "example.com"); err != nil {
		t.Fatalf("equal version migrate: %v", err)
	}
	var version int
	if err := db.db.QueryRow(`SELECT version FROM schema_version`).Scan(&version); err != nil {
		t.Fatal(err)
	}
	if version != 8 {
		t.Fatalf("schema version after no-op migrate = %d, want 8", version)
	}
	if _, err := db.db.Exec(`UPDATE schema_version SET version = ?`, schemaVersion+1); err != nil {
		t.Fatal(err)
	}
	err := migrate(ctx, db.db, "example.com")
	if err == nil || !strings.Contains(err.Error(), "newer") {
		t.Fatalf("migrate against newer schema error = %v, want newer refusal", err)
	}
}

func TestUpsertCVEOriginsDeduplicatesAndStampsOnlyOnChange(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	first := CVEOrigin{
		CVEID: "CVE-2026-0001", OriginKind: "host", OriginKey: "api.example.com",
		Product: "nginx", Version: "1.24.0", Source: "tech_version",
		EvidenceURL: "https://z.example.com/app.js",
	}
	second := first
	second.EvidenceURL = "https://a.example.com/app.js"
	if err := db.UpsertCVEOrigins(ctx, []CVEOrigin{first, second}, 1); err != nil {
		t.Fatal(err)
	}
	var evidenceURL string
	var firstRun, changed int64
	if err := db.db.QueryRow(
		`SELECT evidence_url, first_run_id, last_changed_run_id FROM cve_origins`).
		Scan(&evidenceURL, &firstRun, &changed); err != nil {
		t.Fatal(err)
	}
	if evidenceURL != second.EvidenceURL || firstRun != 1 || changed != 1 {
		t.Fatalf("dedup row = %q %d/%d, want %q 1/1", evidenceURL, firstRun, changed, second.EvidenceURL)
	}
	if err := db.UpsertCVEOrigins(ctx, []CVEOrigin{second, first}, 2); err != nil {
		t.Fatal(err)
	}
	if err := db.db.QueryRow(
		`SELECT evidence_url, first_run_id, last_changed_run_id FROM cve_origins`).
		Scan(&evidenceURL, &firstRun, &changed); err != nil {
		t.Fatal(err)
	}
	if evidenceURL != second.EvidenceURL || changed != 1 {
		t.Fatalf("stable row = %q %d, want %q 1", evidenceURL, changed, second.EvidenceURL)
	}
	third := second
	third.EvidenceURL = "https://0.example.com/app.js"
	if err := db.UpsertCVEOrigins(ctx, []CVEOrigin{third}, 3); err != nil {
		t.Fatal(err)
	}
	if err := db.db.QueryRow(
		`SELECT evidence_url, first_run_id, last_changed_run_id FROM cve_origins`).
		Scan(&evidenceURL, &firstRun, &changed); err != nil {
		t.Fatal(err)
	}
	if evidenceURL != third.EvidenceURL || firstRun != 1 || changed != 3 {
		t.Fatalf("changed row = %q %d/%d, want %q 1/3", evidenceURL, firstRun, changed, third.EvidenceURL)
	}
	if err := db.UpsertCVEOrigins(ctx, []CVEOrigin{second}, 4); err != nil {
		t.Fatal(err)
	}
	if err := db.db.QueryRow(
		`SELECT evidence_url, first_run_id, last_changed_run_id FROM cve_origins`).
		Scan(&evidenceURL, &firstRun, &changed); err != nil {
		t.Fatal(err)
	}
	if evidenceURL != third.EvidenceURL || firstRun != 1 || changed != 3 {
		t.Fatalf("larger URL flipped row = %q %d/%d, want %q 1/3", evidenceURL, firstRun, changed, third.EvidenceURL)
	}
}

func TestDetailPagingReportsRemainingFromCursor(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	const host = "api.example.com"
	for _, suffix := range []string{"0", "1", "2", "3", "4"} {
		bundleURL := "https://api.example.com/" + suffix + ".js"
		if err := db.UpsertEndpoint(ctx, "/api/v1/users", bundleURL, true, 1); err != nil {
			t.Fatal(err)
		}
	}
	seen := map[string]bool{}
	page, err := db.HostDetailGroups(ctx, host, DetailQuery{Group: "endpoints", Limit: 2, Cursor: 0})
	if err != nil {
		t.Fatal(err)
	}
	if len(page) != 1 || page[0].Total != 5 || len(page[0].Rows) != 2 ||
		page[0].Skipped != 3 || !page[0].Truncated {
		t.Fatalf("page 1 = %+v", page)
	}
	for _, row := range page[0].Rows {
		key := row.Values["Endpoint"] + " " + row.Values["BundleURL"]
		if seen[key] {
			t.Fatalf("duplicate row across pages: %q", key)
		}
		seen[key] = true
	}
	page, err = db.HostDetailGroups(ctx, host, DetailQuery{Group: "endpoints", Limit: 2, Cursor: 2})
	if err != nil {
		t.Fatal(err)
	}
	if len(page) != 1 || len(page[0].Rows) != 2 || page[0].Skipped != 1 || !page[0].Truncated {
		t.Fatalf("page 2 = %+v", page)
	}
	for _, row := range page[0].Rows {
		key := row.Values["Endpoint"] + " " + row.Values["BundleURL"]
		if seen[key] {
			t.Fatalf("duplicate row across pages: %q", key)
		}
		seen[key] = true
	}
	page, err = db.HostDetailGroups(ctx, host, DetailQuery{Group: "endpoints", Limit: 2, Cursor: 4})
	if err != nil {
		t.Fatal(err)
	}
	if len(page) != 1 || len(page[0].Rows) != 1 || page[0].Skipped != 0 || page[0].Truncated {
		t.Fatalf("page 3 = %+v", page)
	}
	for _, row := range page[0].Rows {
		key := row.Values["Endpoint"] + " " + row.Values["BundleURL"]
		if seen[key] {
			t.Fatalf("duplicate row across pages: %q", key)
		}
		seen[key] = true
	}
	if len(seen) != 5 {
		t.Fatalf("paged rows = %d, want 5", len(seen))
	}
}

func TestStoreBundleFailureAndEmptyBodyPreserveLastGoodBlob(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	bundle := Bundle{
		URL: "https://example.com/app.js", BundleHost: "example.com",
		StatusCode: 200, Bundler: "esbuild",
	}
	first := []byte("first bundle body")
	firstHash := HashBlob(first)
	if stored, err := db.StoreBundle(ctx, bundle, first, true, 1<<20, 1); err != nil || !stored {
		t.Fatalf("first StoreBundle = %v, %v", stored, err)
	}
	refetched := bundle
	refetched.StatusCode = 403
	refetched.Error = "blocked"
	stored, err := db.StoreBundle(ctx, refetched, nil, true, 1<<20, 2)
	if err != nil || stored {
		t.Fatalf("empty-body StoreBundle = %v, %v", stored, err)
	}
	rows, err := db.ListBundles(ctx, "", 10)
	if err != nil || len(rows) != 1 {
		t.Fatalf("ListBundles = %+v, %v", rows, err)
	}
	if rows[0].BlobHash != firstHash || rows[0].SizeBytes != int64(len(first)) ||
		rows[0].StatusCode != 403 || rows[0].Error != "blocked" {
		t.Fatalf("empty-body metadata row = %+v", rows[0])
	}
	body, err := db.ReadBlob(firstHash)
	if err != nil || string(body) != string(first) {
		t.Fatalf("preserved blob = %q, %v", body, err)
	}
	originalDir := db.blobsDir
	blocker := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	db.blobsDir = blocker
	replacement := []byte("second bundle body")
	failed := bundle
	failed.StatusCode = 500
	failed.Error = "write failed"
	stored, err = db.StoreBundle(ctx, failed, replacement, true, 1<<20, 3)
	if err == nil || stored {
		t.Fatalf("failed-write StoreBundle = %v, %v", stored, err)
	}
	db.blobsDir = originalDir
	rows, err = db.ListBundles(ctx, "", 10)
	if err != nil || len(rows) != 1 {
		t.Fatalf("ListBundles after failure = %+v, %v", rows, err)
	}
	if rows[0].BlobHash != firstHash || rows[0].SizeBytes != int64(len(first)) ||
		rows[0].StatusCode != 500 || rows[0].Error != "write failed" ||
		rows[0].BodyHash != HashBlob(replacement) {
		t.Fatalf("failed-write metadata row = %+v", rows[0])
	}
	if _, err := os.Stat(filepath.Join(originalDir, firstHash)); err != nil {
		t.Fatalf("last good blob deleted after failure: %v", err)
	}
}

func TestMigratedLogRefsDecodeAsEmptyArray(t *testing.T) {
	refs, err := decodeLogRefs("")
	if err != nil {
		t.Fatal(err)
	}
	if refs == nil || len(refs) != 0 {
		t.Fatalf("empty refs = %#v, want non-nil empty slice", refs)
	}
}
