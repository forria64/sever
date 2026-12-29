package store

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLegacyFlatDatabaseMigratesIntoDomainDir(t *testing.T) {
	dir := t.TempDir()
	legacy := filepath.Join(dir, "example.com.db")
	raw, err := sql.Open("sqlite", "file:"+legacy)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`CREATE TABLE schema_version (version INTEGER NOT NULL);
		INSERT INTO schema_version (version) VALUES (?);
		CREATE TABLE marker (value TEXT);
		INSERT INTO marker (value) VALUES ('kept')`, schemaVersion); err != nil {
		_ = raw.Close()
		t.Fatal(err)
	}
	if err := raw.Close(); err != nil {
		t.Fatal(err)
	}

	st, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	db, err := st.Open(context.Background(), "example.com")
	if err != nil {
		t.Fatalf("opening legacy database: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if _, err := os.Stat(filepath.Join(dir, "example.com", "target.db")); err != nil {
		t.Fatalf("target.db missing after migration: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "example.com", "blobs")); err != nil {
		t.Fatalf("blobs dir missing after migration: %v", err)
	}
	if _, err := os.Stat(legacy); !os.IsNotExist(err) {
		t.Fatalf("legacy database still present: %v", err)
	}
	var value string
	if err := db.db.QueryRow(`SELECT value FROM marker`).Scan(&value); err != nil {
		t.Fatalf("legacy row lost: %v", err)
	}
	if value != "kept" {
		t.Fatalf("legacy row = %q, want kept", value)
	}
}

func TestLegacyAndDomainLayoutConflictFailsOpen(t *testing.T) {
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
	legacy, err := os.Create(filepath.Join(dir, "example.com.db"))
	if err != nil {
		t.Fatal(err)
	}
	_ = legacy.Close()
	if _, err := st.Open(context.Background(), "example.com"); err == nil {
		t.Fatal("both layouts must fail to open")
	}
}

func TestStoreDeleteRemovesDomainAndBlobs(t *testing.T) {
	dir := t.TempDir()
	st, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	db, err := st.Open(context.Background(), "example.com")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.StoreBundle(context.Background(),
		Bundle{URL: "https://example.com/app.js", BundleHost: "example.com", StatusCode: 200},
		[]byte("bundle"), true, 1<<20, 1); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()
	legacy := filepath.Join(dir, "example.com.db-wal")
	if err := os.WriteFile(legacy, []byte("stale"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := st.Delete("example.com"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "example.com")); !os.IsNotExist(err) {
		t.Fatalf("domain dir survived delete: %v", err)
	}
	if _, err := os.Stat(legacy); !os.IsNotExist(err) {
		t.Fatalf("legacy sidecar survived delete: %v", err)
	}
}

func TestStoreBundleStoresNewestAndCollectsOldBlob(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	first := []byte("first bundle bytes")
	firstHash := HashBlob(first)
	stored, err := db.StoreBundle(ctx, Bundle{
		URL: "https://example.com/app.js", BundleHost: "example.com", StatusCode: 200,
	}, first, true, 1<<20, 1)
	if err != nil || !stored {
		t.Fatalf("StoreBundle first = %v, %v", stored, err)
	}
	assets, err := db.ListStoredAssets(ctx, "", 10)
	if err != nil || len(assets) != 1 {
		t.Fatalf("ListStoredAssets: %+v, %v", assets, err)
	}
	if assets[0].BlobHash != firstHash || assets[0].SizeBytes != int64(len(first)) {
		t.Fatalf("bundle asset wrong: %+v", assets[0])
	}
	body, err := db.ReadBlob(firstHash)
	if err != nil || string(body) != string(first) {
		t.Fatalf("ReadBlob = %q, %v", body, err)
	}

	second := []byte("second bundle bytes")
	secondHash := HashBlob(second)
	stored, err = db.StoreBundle(ctx, Bundle{
		URL: "https://example.com/app.js", BundleHost: "example.com", StatusCode: 200,
	}, second, true, 1<<20, 2)
	if err != nil || !stored {
		t.Fatalf("StoreBundle second = %v, %v", stored, err)
	}
	if _, err := os.Stat(filepath.Join(db.blobsDir, firstHash)); !os.IsNotExist(err) {
		t.Fatalf("old blob survived replacement: %v", err)
	}
	assets, err = db.ListStoredAssets(ctx, "", 10)
	if err != nil || len(assets) != 1 || assets[0].BlobHash != secondHash {
		t.Fatalf("newest bundle asset wrong: %+v, %v", assets, err)
	}

	stored, err = db.StoreBundle(ctx, Bundle{
		URL: "https://example.com/app.js", BundleHost: "example.com", StatusCode: 200,
		Error: "fetch failed",
	}, nil, true, 1<<20, 3)
	if err != nil || stored {
		t.Fatalf("StoreBundle failed fetch = %v, %v", stored, err)
	}
	assets, err = db.ListStoredAssets(ctx, "", 10)
	if err != nil || len(assets) != 1 || assets[0].BlobHash != secondHash {
		t.Fatalf("failed fetch must preserve the last good blob: %+v, %v", assets, err)
	}
	if _, err := os.Stat(filepath.Join(db.blobsDir, secondHash)); err != nil {
		t.Fatalf("old blob deleted on failed fetch: %v", err)
	}
}

func TestStoreBundleDeduplicatesAcrossURLs(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	body := []byte("shared body")
	hash := HashBlob(body)
	for _, url := range []string{"https://example.com/a.js", "https://example.com/b.js"} {
		stored, err := db.StoreBundle(ctx, Bundle{
			URL: url, BundleHost: "example.com", StatusCode: 200,
		}, body, true, 1<<20, 1)
		if err != nil || !stored {
			t.Fatalf("StoreBundle %s = %v, %v", url, stored, err)
		}
	}
	if _, err := os.Stat(filepath.Join(db.blobsDir, hash)); err != nil {
		t.Fatalf("shared blob missing: %v", err)
	}
	if _, err := db.StoreBundle(ctx, Bundle{
		URL: "https://example.com/a.js", BundleHost: "example.com", StatusCode: 200,
	}, []byte("replacement a"), true, 1<<20, 2); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(db.blobsDir, hash)); err != nil {
		t.Fatalf("shared blob deleted while still referenced: %v", err)
	}
	if _, err := db.StoreBundle(ctx, Bundle{
		URL: "https://example.com/b.js", BundleHost: "example.com", StatusCode: 200,
	}, []byte("replacement b"), true, 1<<20, 3); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(db.blobsDir, hash)); !os.IsNotExist(err) {
		t.Fatalf("unreferenced shared blob survived: %v", err)
	}
}

func TestStoreBundleSkipsBodyOutsideStoragePolicyOrBudget(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	body := []byte("body bytes")
	hash := HashBlob(body)
	stored, err := db.StoreBundle(ctx, Bundle{
		URL: "https://example.com/off.js", BundleHost: "example.com", StatusCode: 200,
	}, body, false, 1<<20, 1)
	if err != nil || stored {
		t.Fatalf("off-policy StoreBundle = %v, %v", stored, err)
	}
	rows, err := db.ListBundles(ctx, "", 10)
	if err != nil || len(rows) != 1 {
		t.Fatalf("ListBundles: %+v, %v", rows, err)
	}
	if rows[0].BodyHash != hash || rows[0].BlobHash != "" {
		t.Fatalf("off-policy row wrong: %+v", rows[0])
	}
	if _, err := os.Stat(filepath.Join(db.blobsDir, hash)); !os.IsNotExist(err) {
		t.Fatalf("off-policy blob written: %v", err)
	}

	stored, err = db.StoreBundle(ctx, Bundle{
		URL: "https://example.com/budget.js", BundleHost: "example.com", StatusCode: 200,
	}, body, true, int64(len(body)-1), 2)
	if err != nil || stored {
		t.Fatalf("over-budget StoreBundle = %v, %v", stored, err)
	}
	rows, err = db.ListBundles(ctx, "", 10)
	if err != nil || len(rows) != 2 {
		t.Fatalf("ListBundles after budget skip: %+v, %v", rows, err)
	}
	var budgetRow Bundle
	for _, row := range rows {
		if row.URL == "https://example.com/budget.js" {
			budgetRow = row
		}
	}
	if budgetRow.BodyHash != hash || budgetRow.BlobHash != "" {
		t.Fatalf("over-budget row wrong: %+v", budgetRow)
	}
}

func TestStoreSourceMapStoresReplacesAndDeletesBlob(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	first := []byte(`{"version":3,"sources":["a.js"]}`)
	firstHash := HashBlob(first)
	stored, err := db.StoreSourceMap(ctx, SourceMap{
		BundleURL: "https://example.com/app.js", MapURL: "https://example.com/app.js.map",
		StatusCode: 200, SourceCount: 1,
	}, first, true, 1<<20, 1)
	if err != nil || !stored {
		t.Fatalf("StoreSourceMap = %v, %v", stored, err)
	}
	maps, err := db.ListSourceMaps(ctx, 10)
	if err != nil || len(maps) != 1 || maps[0].BlobHash != firstHash {
		t.Fatalf("ListSourceMaps = %+v, %v", maps, err)
	}
	if err := db.CheckBlob(firstHash); err != nil {
		t.Fatalf("CheckBlob: %v", err)
	}
	second := []byte(`{"version":3,"sources":["b.js"]}`)
	secondHash := HashBlob(second)
	stored, err = db.StoreSourceMap(ctx, SourceMap{
		BundleURL: "https://example.com/app.js", MapURL: "https://example.com/app.js.map",
		StatusCode: 200, SourceCount: 1,
	}, second, true, 1<<20, 1)
	if err != nil || !stored {
		t.Fatalf("StoreSourceMap replacement = %v, %v", stored, err)
	}
	maps, err = db.ListSourceMaps(ctx, 10)
	if err != nil || len(maps) != 1 || maps[0].BlobHash != secondHash {
		t.Fatalf("ListSourceMaps after replace = %+v, %v", maps, err)
	}
	if body, err := db.ReadBlob(secondHash); err != nil || string(body) != string(second) {
		t.Fatalf("replacement blob = %q, %v", body, err)
	}
	if _, err := os.Stat(filepath.Join(db.blobsDir, firstHash)); !os.IsNotExist(err) {
		t.Fatalf("old map blob survived replacement: %v", err)
	}
	if err := db.DeleteSourceMap(ctx, "https://example.com/app.js"); err != nil {
		t.Fatalf("DeleteSourceMap: %v", err)
	}
	if _, err := os.Stat(filepath.Join(db.blobsDir, secondHash)); !os.IsNotExist(err) {
		t.Fatalf("map blob survived delete: %v", err)
	}
	maps, err = db.ListSourceMaps(ctx, 10)
	if err != nil || len(maps) != 0 {
		t.Fatalf("ListSourceMaps after delete = %+v, %v", maps, err)
	}
	if err := db.DeleteSourceMap(ctx, "https://example.com/app.js"); err != nil {
		t.Fatalf("idempotent DeleteSourceMap: %v", err)
	}
}

func TestDeleteSourceMapKeepsBlobReferencedByBundle(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	shared := []byte("shared body")
	sharedHash := HashBlob(shared)
	if _, err := db.StoreBundle(ctx, Bundle{
		URL: "https://example.com/app.js", BundleHost: "example.com", StatusCode: 200,
	}, shared, true, 1<<20, 1); err != nil {
		t.Fatal(err)
	}
	if _, err := db.StoreSourceMap(ctx, SourceMap{
		BundleURL: "https://example.com/app.js", MapURL: "https://example.com/app.js.map",
		StatusCode: 200,
	}, shared, true, 1<<20, 1); err != nil {
		t.Fatal(err)
	}
	if err := db.DeleteSourceMap(ctx, "https://example.com/app.js"); err != nil {
		t.Fatalf("DeleteSourceMap: %v", err)
	}
	if err := db.CheckBlob(sharedHash); err != nil {
		t.Fatalf("shared blob deleted while bundle still references it: %v", err)
	}
}

func TestBlobReadRejectsInvalidHash(t *testing.T) {
	db := openTestDB(t)
	valid := HashBlob([]byte("body"))
	if !validBlobHash(valid) {
		t.Fatalf("valid hash rejected: %q", valid)
	}
	invalid := []string{
		"",
		"../escape",
		strings.ToUpper(valid),
		strings.Repeat("g", 64),
	}
	for _, hash := range invalid {
		if err := db.CheckBlob(hash); err == nil {
			t.Fatalf("CheckBlob accepted invalid hash %q", hash)
		}
		if _, err := db.ReadBlob(hash); err == nil {
			t.Fatalf("ReadBlob accepted invalid hash %q", hash)
		}
	}
}

func TestStoreBundleBudgetCountsExistingUsageAndDedup(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	first := []byte("0123456789")
	firstHash := HashBlob(first)
	stored, err := db.StoreBundle(ctx, Bundle{
		URL: "https://example.com/a.js", BundleHost: "example.com", StatusCode: 200,
	}, first, true, 100, 1)
	if err != nil || !stored {
		t.Fatalf("first StoreBundle = %v, %v", stored, err)
	}
	second := []byte("abcde")
	stored, err = db.StoreBundle(ctx, Bundle{
		URL: "https://example.com/b.js", BundleHost: "example.com", StatusCode: 200,
	}, second, true, 12, 2)
	if err != nil || stored {
		t.Fatalf("second StoreBundle should skip against used bytes: %v, %v", stored, err)
	}
	rows, err := db.ListBundles(ctx, "", 10)
	if err != nil || len(rows) != 2 {
		t.Fatalf("ListBundles = %+v, %v", rows, err)
	}
	for _, row := range rows {
		if row.URL == "https://example.com/b.js" && row.BlobHash != "" {
			t.Fatalf("over-budget row has blob: %+v", row)
		}
	}
	stored, err = db.StoreBundle(ctx, Bundle{
		URL: "https://example.com/c.js", BundleHost: "example.com", StatusCode: 200,
	}, first, true, 10, 3)
	if err != nil || !stored {
		t.Fatalf("dedup StoreBundle at cap = %v, %v", stored, err)
	}
	rows, err = db.ListBundles(ctx, "", 10)
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range rows {
		if row.URL == "https://example.com/c.js" && row.BlobHash != firstHash {
			t.Fatalf("dedup row wrong: %+v", row)
		}
	}
}

func TestStoreBundleKeepsMetadataWhenBlobWriteFails(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	blocker := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	db.blobsDir = blocker
	body := []byte("bundle body")
	stored, err := db.StoreBundle(ctx, Bundle{
		URL: "https://example.com/app.js", BundleHost: "example.com", StatusCode: 200,
	}, body, true, 1<<20, 1)
	if err == nil || stored {
		t.Fatalf("StoreBundle failure path = %v, %v", stored, err)
	}
	rows, listErr := db.ListBundles(ctx, "", 10)
	if listErr != nil || len(rows) != 1 {
		t.Fatalf("metadata row missing after blob failure: %+v, %v", rows, listErr)
	}
	if rows[0].BodyHash != HashBlob(body) || rows[0].BlobHash != "" || rows[0].SizeBytes != 0 {
		t.Fatalf("metadata row wrong after blob failure: %+v", rows[0])
	}
	stored, err = db.StoreSourceMap(ctx, SourceMap{
		BundleURL: "https://example.com/app.js", MapURL: "https://example.com/app.js.map",
		StatusCode: 200,
	}, []byte(`{"version":3}`), true, 1<<20, 1)
	if err == nil || stored {
		t.Fatalf("StoreSourceMap failure path = %v, %v", stored, err)
	}
	maps, listErr := db.ListSourceMaps(ctx, 10)
	if listErr != nil || len(maps) != 1 || maps[0].BlobHash != "" {
		t.Fatalf("map metadata row wrong after blob failure: %+v, %v", maps, listErr)
	}
}

func TestMigrateLegacyLayoutMovesSidecars(t *testing.T) {
	dir := t.TempDir()
	targetDir := filepath.Join(dir, "example.com")
	targetPath := filepath.Join(targetDir, "target.db")
	legacyBase := filepath.Join(dir, "example.com.db")
	for name, content := range map[string]string{
		legacyBase:          "db",
		legacyBase + "-wal": "wal",
		legacyBase + "-shm": "shm",
	} {
		if err := os.WriteFile(name, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := migrateLegacyLayout(dir, "example.com", targetDir, targetPath); err != nil {
		t.Fatalf("migrateLegacyLayout: %v", err)
	}
	for name, want := range map[string]string{
		targetPath:          "db",
		targetPath + "-wal": "wal",
		targetPath + "-shm": "shm",
	} {
		data, err := os.ReadFile(name)
		if err != nil || string(data) != want {
			t.Fatalf("migrated file %s = %q, %v", name, data, err)
		}
	}
	for _, legacy := range []string{legacyBase, legacyBase + "-wal", legacyBase + "-shm"} {
		if _, err := os.Stat(legacy); !os.IsNotExist(err) {
			t.Fatalf("legacy file survived migration: %s: %v", legacy, err)
		}
	}
}

func TestListStoredAssetsEscapesLikeWildcardsAndMatchesMapURL(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	for _, entry := range []struct {
		url  string
		host string
		body string
	}{
		{"https://plain.example.com/app.js", "plain.example.com", "one"},
		{"https://a_b.example.com/app.js", "a_b.example.com", "two"},
		{"https://pct.example.com/100%.js", "pct.example.com", "three"},
	} {
		if _, err := db.StoreBundle(ctx, Bundle{
			URL: entry.url, BundleHost: entry.host, StatusCode: 200,
		}, []byte(entry.body), true, 1<<20, 1); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.StoreSourceMap(ctx, SourceMap{
		BundleURL: "https://plain.example.com/app.js",
		MapURL:    "https://plain.example.com/app.js.map", StatusCode: 200,
	}, []byte(`{"version":3}`), true, 1<<20, 1); err != nil {
		t.Fatal(err)
	}
	underscore, err := db.ListStoredAssets(ctx, "_", 10)
	if err != nil || len(underscore) != 1 || underscore[0].BundleURL != "https://a_b.example.com/app.js" {
		t.Fatalf("underscore filter = %+v, %v", underscore, err)
	}
	percent, err := db.ListStoredAssets(ctx, "%", 10)
	if err != nil || len(percent) != 1 || percent[0].BundleURL != "https://pct.example.com/100%.js" {
		t.Fatalf("percent filter = %+v, %v", percent, err)
	}
	maps, err := db.ListStoredAssets(ctx, ".map", 10)
	if err != nil || len(maps) != 1 || maps[0].Kind != StoredAssetKindMap ||
		maps[0].MapURL != "https://plain.example.com/app.js.map" {
		t.Fatalf("map url filter = %+v, %v", maps, err)
	}
}

func TestListStoredAssetsFiltersAndOrders(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	body := []byte("asset bytes")
	_, _ = db.StoreBundle(ctx, Bundle{
		URL: "https://b.example.com/b.js", BundleHost: "b.example.com", StatusCode: 200,
	}, body, true, 1<<20, 1)
	_, _ = db.StoreBundle(ctx, Bundle{
		URL: "https://a.example.com/a.js", BundleHost: "a.example.com", StatusCode: 200,
	}, body, true, 1<<20, 1)
	_, _ = db.StoreSourceMap(ctx, SourceMap{
		BundleURL: "https://a.example.com/a.js", MapURL: "https://a.example.com/a.js.map",
		StatusCode: 200,
	}, body, true, 1<<20, 1)
	assets, err := db.ListStoredAssets(ctx, "", 10)
	if err != nil {
		t.Fatalf("ListStoredAssets: %v", err)
	}
	if len(assets) != 3 || assets[0].BundleURL != "https://a.example.com/a.js" ||
		assets[1].Kind != "map" || assets[2].BundleURL != "https://b.example.com/b.js" {
		t.Fatalf("asset order wrong: %+v", assets)
	}
	filtered, err := db.ListStoredAssets(ctx, "b.example.com", 10)
	if err != nil || len(filtered) != 1 || filtered[0].BundleURL != "https://b.example.com/b.js" {
		t.Fatalf("asset filter wrong: %+v, %v", filtered, err)
	}
	limited, err := db.ListStoredAssets(ctx, "", 1)
	if err != nil || len(limited) != 1 {
		t.Fatalf("asset limit wrong: %+v, %v", limited, err)
	}
}
