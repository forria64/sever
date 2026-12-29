package server

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/forria64/sever/internal/config"
	"github.com/forria64/sever/internal/store"
)

func seedPullAssets(t *testing.T, st *store.Store) {
	t.Helper()
	ctx := context.Background()
	db, err := st.Open(ctx, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	bundleBody := []byte("console.log('bundle')")
	if _, err := db.StoreBundle(ctx, store.Bundle{
		URL: "https://www.example.com/static/app.js", BundleHost: "www.example.com",
		StatusCode: 200, Bundler: "webpack",
	}, bundleBody, true, 1<<20, 1); err != nil {
		t.Fatal(err)
	}
	mapBody := []byte(`{"version":3,"sources":["app.js"]}`)
	if _, err := db.StoreSourceMap(ctx, store.SourceMap{
		BundleURL:  "https://www.example.com/static/app.js",
		MapURL:     "https://www.example.com/static/app.js.map",
		StatusCode: 200, SourceCount: 1,
	}, mapBody, true, 1<<20, 1); err != nil {
		t.Fatal(err)
	}
}

func readManifest(t *testing.T, outDir string) pullManifest {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(outDir, "manifest.json"))
	if err != nil {
		t.Fatalf("manifest: %v", err)
	}
	var manifest pullManifest
	if err := json.Unmarshal(raw, &manifest); err != nil {
		t.Fatalf("manifest decode: %v", err)
	}
	return manifest
}

func TestPullBundlesWritesAssetsAndManifest(t *testing.T) {
	h := newHarness(t)
	seedPullAssets(t, h.st)
	outDir := t.TempDir()
	res, out, err := h.server.pullBundles(t.Context(), nil, pullBundlesInput{
		Domain: "example.com", Dir: outDir,
	})
	if err != nil || res != nil {
		t.Fatalf("pullBundles = %v, %v", res, err)
	}
	bundleBody := []byte("console.log('bundle')")
	mapBody := []byte(`{"version":3,"sources":["app.js"]}`)
	if out.Bundles != 1 || out.Maps != 1 ||
		out.Bytes != int64(len(bundleBody)+len(mapBody)) {
		t.Fatalf("pull output wrong: %+v", out)
	}
	bundlePath := filepath.Join(outDir, "www.example.com", "static", "app.js")
	mapPath := bundlePath + ".map"
	if data, err := os.ReadFile(bundlePath); err != nil ||
		string(data) != string(bundleBody) {
		t.Fatalf("bundle file = %q, %v", data, err)
	}
	if data, err := os.ReadFile(mapPath); err != nil ||
		string(data) != string(mapBody) {
		t.Fatalf("map file = %q, %v", data, err)
	}
	manifest := readManifest(t, outDir)
	if manifest.Domain != "example.com" || len(manifest.Files) != 2 {
		t.Fatalf("manifest = %+v", manifest)
	}
	bundleEntry := manifest.Files[0]
	if bundleEntry.Kind != store.StoredAssetKindBundle ||
		bundleEntry.BundleURL != "https://www.example.com/static/app.js" ||
		bundleEntry.MapURL != "" ||
		bundleEntry.Path != "www.example.com/static/app.js" ||
		bundleEntry.SHA256 != store.HashBlob(bundleBody) ||
		bundleEntry.Bytes != int64(len(bundleBody)) ||
		bundleEntry.StatusCode != 200 || bundleEntry.Bundler != "webpack" {
		t.Fatalf("bundle manifest entry wrong: %+v", bundleEntry)
	}
	mapEntry := manifest.Files[1]
	if mapEntry.Kind != store.StoredAssetKindMap ||
		mapEntry.BundleURL != "https://www.example.com/static/app.js" ||
		mapEntry.MapURL != "https://www.example.com/static/app.js.map" ||
		mapEntry.Path != "www.example.com/static/app.js.map" ||
		mapEntry.SHA256 != store.HashBlob(mapBody) ||
		mapEntry.Bytes != int64(len(mapBody)) ||
		mapEntry.StatusCode != 200 || mapEntry.Bundler != "" {
		t.Fatalf("map manifest entry wrong: %+v", mapEntry)
	}
	if out.Manifest != filepath.Join(outDir, manifestName) {
		t.Fatalf("manifest path = %q", out.Manifest)
	}
}

func TestPullBundlesRefusesMissingDirAndInvalidDomain(t *testing.T) {
	h := newHarness(t)
	res, _, err := h.server.pullBundles(t.Context(), nil, pullBundlesInput{
		Domain: "example.com", Dir: "   ",
	})
	if err != nil {
		t.Fatal(err)
	}
	outcome := decodeOutcome(t, res)
	if outcome == nil || outcome.Status != StatusRefused || outcome.Reason != ReasonInvalidDir {
		t.Fatalf("missing dir outcome = %+v", outcome)
	}
	res, _, err = h.server.pullBundles(t.Context(), nil, pullBundlesInput{
		Domain: "bad//domain", Dir: t.TempDir(),
	})
	if err != nil {
		t.Fatal(err)
	}
	outcome = decodeOutcome(t, res)
	if outcome == nil || outcome.Status != StatusRefused || outcome.Reason != ReasonInvalidDomain {
		t.Fatalf("invalid domain outcome = %+v", outcome)
	}
}

func TestPullBundlesUnknownDomainRefusedWithoutCreatingTarget(t *testing.T) {
	h := newHarness(t)
	outDir := t.TempDir()
	res, _, err := h.server.pullBundles(t.Context(), nil, pullBundlesInput{
		Domain: "nosuch.example.org", Dir: outDir,
	})
	if err != nil {
		t.Fatal(err)
	}
	outcome := decodeOutcome(t, res)
	if outcome == nil || outcome.Status != StatusRefused || outcome.Reason != ReasonNoRuns {
		t.Fatalf("unknown domain outcome = %+v", outcome)
	}
	domains, err := h.st.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(domains) != 0 {
		t.Fatalf("pull created targets for unknown domain: %v", domains)
	}
	entries, err := os.ReadDir(outDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("pull wrote output for unknown domain: %v", entries)
	}
}

func TestPullBundlesFiltersByQueryAndLimit(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	db, err := h.st.Open(ctx, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"a.example.com", "b.example.com"} {
		url := "https://" + host + "/app.js"
		if _, err := db.StoreBundle(ctx, store.Bundle{
			URL: url, BundleHost: host, StatusCode: 200,
		}, []byte("body"), true, 1<<20, 1); err != nil {
			t.Fatal(err)
		}
	}
	_ = db.Close()
	outDir := t.TempDir()
	_, out, err := h.server.pullBundles(t.Context(), nil, pullBundlesInput{
		Domain: "example.com", Dir: outDir, Query: "a.example.com",
	})
	if err != nil || out.Bundles != 1 {
		t.Fatalf("query filter pull = %+v, %v", out, err)
	}
	limitDir := t.TempDir()
	_, out, err = h.server.pullBundles(t.Context(), nil, pullBundlesInput{
		Domain: "example.com", Dir: limitDir, Limit: 1,
	})
	if err != nil || out.Bundles != 1 {
		t.Fatalf("limit pull = %+v, %v", out, err)
	}
	h.cfg.Storage.MaxSectionRecords = 1
	clampDir := t.TempDir()
	_, out, err = h.server.pullBundles(t.Context(), nil, pullBundlesInput{
		Domain: "example.com", Dir: clampDir, Limit: 10,
	})
	if err != nil || out.Bundles != 1 {
		t.Fatalf("limit clamp pull = %+v, %v", out, err)
	}
	defaultDir := t.TempDir()
	_, out, err = h.server.pullBundles(t.Context(), nil, pullBundlesInput{
		Domain: "example.com", Dir: defaultDir,
	})
	if err != nil || out.Bundles != 1 {
		t.Fatalf("default limit pull = %+v, %v", out, err)
	}
}

func TestPullBundlesPullsMapWithoutBundleWhenQueryMatchesMapURL(t *testing.T) {
	h := newHarness(t)
	seedPullAssets(t, h.st)
	outDir := t.TempDir()
	_, out, err := h.server.pullBundles(t.Context(), nil, pullBundlesInput{
		Domain: "example.com", Dir: outDir, Query: ".map",
	})
	if err != nil || out.Bundles != 0 || out.Maps != 1 {
		t.Fatalf("map-only pull = %+v, %v", out, err)
	}
	manifest := readManifest(t, outDir)
	if len(manifest.Files) != 1 || manifest.Files[0].Kind != store.StoredAssetKindMap ||
		manifest.Files[0].Path != "www.example.com/static/app.js.map" {
		t.Fatalf("map-only manifest wrong: %+v", manifest)
	}
	data, err := os.ReadFile(filepath.Join(outDir, "www.example.com", "static", "app.js.map"))
	if err != nil || string(data) != `{"version":3,"sources":["app.js"]}` {
		t.Fatalf("map-only file = %q, %v", data, err)
	}
	if _, err := os.Stat(filepath.Join(outDir, "www.example.com", "static", "app.js")); !os.IsNotExist(err) {
		t.Fatalf("map-only pull wrote bundle file: %v", err)
	}
}

func TestPullBundlesMapOnlyPullResolvesOwnURLCollision(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	db, err := h.st.Open(ctx, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	// A full pull contains a bundle whose URL path is the map's own
	// URL path, so the map cannot keep the clean path either way; the
	// query selects the map alone, which is the map-without-bundle
	// shape whose path stability this test pins.
	if _, err := db.StoreBundle(ctx, store.Bundle{
		URL: "https://www.example.com/static/app.js.map", BundleHost: "www.example.com",
		StatusCode: 200,
	}, []byte("bundle owning the map's clean path"), true, 1<<20, 1); err != nil {
		t.Fatal(err)
	}
	if _, err := db.StoreSourceMap(ctx, store.SourceMap{
		BundleURL:  "https://www.example.com/static/app.js",
		MapURL:     "https://www.example.com/static/app.js.map",
		StatusCode: 200, SourceCount: 1,
	}, []byte(`{"version":3}`), true, 1<<20, 1); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()
	outDir := t.TempDir()
	_, out, err := h.server.pullBundles(t.Context(), nil, pullBundlesInput{
		Domain: "example.com", Dir: outDir, Query: "app.js.map",
	})
	if err != nil || out.Bundles != 1 || out.Maps != 1 {
		t.Fatalf("collision pull = %+v, %v", out, err)
	}
	manifest := readManifest(t, outDir)
	if len(manifest.Files) != 2 {
		t.Fatalf("collision manifest = %+v", manifest)
	}
	byKind := map[string]string{}
	for _, entry := range manifest.Files {
		if byKind[entry.Kind] != "" {
			t.Fatalf("duplicate kind %s in manifest: %+v", entry.Kind, manifest)
		}
		byKind[entry.Kind] = entry.Path
	}
	// The asset list orders by bundle URL first, so the map row
	// (bundle_url app.js) precedes the bundle row (app.js.map) and
	// claims the clean path; the bundle is then disambiguated instead.
	if byKind[store.StoredAssetKindMap] != "www.example.com/static/app.js.map" {
		t.Fatalf("map did not keep its own path: %+v", manifest)
	}
	bundlePath := byKind[store.StoredAssetKindBundle]
	if bundlePath == byKind[store.StoredAssetKindMap] ||
		!strings.HasPrefix(bundlePath, "www.example.com/static/app.js-") ||
		!strings.HasSuffix(bundlePath, ".map") {
		t.Fatalf("bundle path was not disambiguated: %+v", manifest)
	}
	data, err := os.ReadFile(filepath.Join(outDir, filepath.FromSlash(byKind[store.StoredAssetKindMap])))
	if err != nil || string(data) != `{"version":3}` {
		t.Fatalf("map file = %q, %v", data, err)
	}
}

func TestPullBundlesSanitizesPathsAndDisambiguatesCollisions(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	db, err := h.st.Open(ctx, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	urls := []string{
		"https://example.com/../../etc/passwd",
		"https://example.com/app.js?v=1",
		"https://example.com/app.js?v=2",
	}
	bodies := map[string]string{}
	for i, url := range urls {
		body := "body-" + string(rune('a'+i))
		bodies[url] = body
		if _, err := db.StoreBundle(ctx, store.Bundle{
			URL: url, BundleHost: "example.com", StatusCode: 200,
		}, []byte(body), true, 1<<20, 1); err != nil {
			t.Fatal(err)
		}
	}
	_ = db.Close()
	outDir := t.TempDir()
	_, out, err := h.server.pullBundles(t.Context(), nil, pullBundlesInput{
		Domain: "example.com", Dir: outDir,
	})
	if err != nil || out.Bundles != 3 {
		t.Fatalf("collision pull = %+v, %v", out, err)
	}
	manifest := readManifest(t, outDir)
	paths := map[string]bool{}
	byURL := map[string]string{}
	for _, entry := range manifest.Files {
		if paths[entry.Path] {
			t.Fatalf("duplicate manifest path: %q", entry.Path)
		}
		paths[entry.Path] = true
		byURL[entry.BundleURL] = entry.Path
		joined := filepath.Join(outDir, filepath.FromSlash(entry.Path))
		rel, err := filepath.Rel(outDir, joined)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
			t.Fatalf("manifest path escaped output dir: %q", entry.Path)
		}
		data, err := os.ReadFile(joined)
		if err != nil || string(data) != bodies[entry.BundleURL] {
			t.Fatalf("file %q = %q, want %q: %v",
				entry.Path, data, bodies[entry.BundleURL], err)
		}
	}
	if byURL[urls[0]] != "example.com/_/_/etc/passwd" {
		t.Fatalf("traversal path = %q, want sanitized literal", byURL[urls[0]])
	}
	if byURL[urls[1]] != "example.com/app.js" {
		t.Fatalf("first app.js path = %q", byURL[urls[1]])
	}
	secondPath := byURL[urls[2]]
	if secondPath == byURL[urls[1]] || !strings.HasPrefix(secondPath, "example.com/app-") ||
		!strings.HasSuffix(secondPath, ".js") {
		t.Fatalf("disambiguated app.js path = %q", secondPath)
	}
}

func TestPullBundlesResolvesFileDirectoryAndManifestPrefixCollisions(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	db, err := h.st.Open(ctx, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	bodies := map[string]string{
		"https://example.com/app.js":     "file body",
		"https://example.com/app.js/foo": "nested body",
		"https://manifest.json/index.js": "manifest host body",
	}
	for url, body := range bodies {
		parsedHost := "example.com"
		if strings.HasPrefix(url, "https://manifest.json/") {
			parsedHost = "manifest.json"
		}
		if _, err := db.StoreBundle(ctx, store.Bundle{
			URL: url, BundleHost: parsedHost, StatusCode: 200,
		}, []byte(body), true, 1<<20, 1); err != nil {
			t.Fatal(err)
		}
	}
	_ = db.Close()
	outDir := t.TempDir()
	_, out, err := h.server.pullBundles(t.Context(), nil, pullBundlesInput{
		Domain: "example.com", Dir: outDir,
	})
	if err != nil || out.Bundles != 3 {
		t.Fatalf("prefix collision pull = %+v, %v", out, err)
	}
	manifest := readManifest(t, outDir)
	if len(manifest.Files) != 3 {
		t.Fatalf("prefix collision manifest = %+v", manifest)
	}
	seen := map[string]bool{}
	for _, entry := range manifest.Files {
		if entry.Path == manifestName || strings.HasPrefix(entry.Path, manifestName+"/") {
			t.Fatalf("manifest collision path = %q", entry.Path)
		}
		if seen[entry.Path] {
			t.Fatalf("duplicate path %q", entry.Path)
		}
		seen[entry.Path] = true
		data, err := os.ReadFile(filepath.Join(outDir, filepath.FromSlash(entry.Path)))
		if err != nil || string(data) != bodies[entry.BundleURL] {
			t.Fatalf("file %q = %q, want %q: %v",
				entry.Path, data, bodies[entry.BundleURL], err)
		}
	}
	if seen["manifest.json"] {
		t.Fatal("manifest.json path was claimed by an asset")
	}
}

func TestPullBundlesHashFailurePreservesManifestAndCleansStagedFiles(t *testing.T) {
	dir := t.TempDir()
	cfg, err := config.LoadDefault()
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.New(dir)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	db, err := st.Open(ctx, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"a", "b"} {
		stored, err := db.StoreBundle(ctx, store.Bundle{
			URL: "https://www.example.com/" + name + ".js", BundleHost: "www.example.com",
			StatusCode: 200,
		}, []byte("body-"+name), true, 1<<20, 1)
		if err != nil || !stored {
			t.Fatalf("StoreBundle %s = %v, %v", name, stored, err)
		}
	}
	rows, err := db.ListBundles(ctx, "", 10)
	if err != nil || len(rows) != 2 {
		t.Fatalf("ListBundles = %+v, %v", rows, err)
	}
	badHash := rows[1].BlobHash
	if err := os.WriteFile(
		filepath.Join(dir, "example.com", "blobs", badHash),
		[]byte("corrupted"), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()
	server := &Server{Store: st, Config: cfg}
	outDir := t.TempDir()
	oldManifest := []byte("old manifest")
	if err := os.WriteFile(filepath.Join(outDir, manifestName), oldManifest, 0o600); err != nil {
		t.Fatal(err)
	}
	res, _, err := server.pullBundles(ctx, nil, pullBundlesInput{
		Domain: "example.com", Dir: outDir, Overwrite: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	outcome := decodeOutcome(t, res)
	if outcome == nil || outcome.Status != StatusFailed {
		t.Fatalf("hash failure outcome = %+v", outcome)
	}
	data, err := os.ReadFile(filepath.Join(outDir, manifestName))
	if err != nil || string(data) != string(oldManifest) {
		t.Fatalf("old manifest changed: %q, %v", data, err)
	}
	err = filepath.Walk(outDir, func(path string, info os.FileInfo, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if info.IsDir() || path == filepath.Join(outDir, manifestName) {
			return nil
		}
		t.Fatalf("staged or partial file left behind: %s", path)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestPullBundlesOverwritesAndPreservesUnrelatedFiles(t *testing.T) {
	h := newHarness(t)
	seedPullAssets(t, h.st)
	outDir := t.TempDir()
	keep := filepath.Join(outDir, "keep.txt")
	if err := os.WriteFile(keep, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := h.server.pullBundles(t.Context(), nil, pullBundlesInput{
		Domain: "example.com", Dir: outDir,
	}); err != nil {
		t.Fatal(err)
	}
	bundlePath := filepath.Join(outDir, "www.example.com", "static", "app.js")
	if err := os.WriteFile(bundlePath, []byte("stale"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := h.server.pullBundles(t.Context(), nil, pullBundlesInput{
		Domain: "example.com", Dir: outDir, Overwrite: true,
	}); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(bundlePath); err != nil || string(data) != "console.log('bundle')" {
		t.Fatalf("re-pull did not overwrite bundle: %q, %v", data, err)
	}
	if data, err := os.ReadFile(keep); err != nil || string(data) != "keep" {
		t.Fatalf("unrelated file changed: %q, %v", data, err)
	}
}

func TestPullBundlesFailsBeforeWritingWhenBlobMissing(t *testing.T) {
	dir := t.TempDir()
	cfg, err := config.LoadDefault()
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.New(dir)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	db, err := st.Open(ctx, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	stored, err := db.StoreBundle(ctx, store.Bundle{
		URL: "https://www.example.com/app.js", BundleHost: "www.example.com",
		StatusCode: 200,
	}, []byte("missing soon"), true, 1<<20, 1)
	if err != nil || !stored {
		t.Fatalf("StoreBundle = %v, %v", stored, err)
	}
	rows, err := db.ListBundles(ctx, "", 10)
	if err != nil || len(rows) != 1 {
		t.Fatalf("ListBundles = %+v, %v", rows, err)
	}
	blobHash := rows[0].BlobHash
	if err := os.Remove(filepath.Join(dir, "example.com", "blobs", blobHash)); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()
	server := &Server{Store: st, Config: cfg}
	outDir := t.TempDir()
	res, _, err := server.pullBundles(ctx, nil, pullBundlesInput{
		Domain: "example.com", Dir: outDir,
	})
	if err != nil {
		t.Fatal(err)
	}
	outcome := decodeOutcome(t, res)
	if outcome == nil || outcome.Status != StatusFailed {
		t.Fatalf("missing blob outcome = %+v", outcome)
	}
	if !strings.Contains(outcome.Message, "https://www.example.com/app.js") ||
		!strings.Contains(outcome.Message, blobHash) {
		t.Fatalf("missing blob message lacks url or hash: %q", outcome.Message)
	}
	entries, err := os.ReadDir(outDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("failed preflight wrote output: %v", entries)
	}
}

func TestPullBundlesFailsWhenBlobHashMismatches(t *testing.T) {
	dir := t.TempDir()
	cfg, err := config.LoadDefault()
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.New(dir)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	db, err := st.Open(ctx, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	stored, err := db.StoreBundle(ctx, store.Bundle{
		URL: "https://www.example.com/app.js", BundleHost: "www.example.com",
		StatusCode: 200,
	}, []byte("original body"), true, 1<<20, 1)
	if err != nil || !stored {
		t.Fatalf("StoreBundle = %v, %v", stored, err)
	}
	rows, err := db.ListBundles(ctx, "", 10)
	if err != nil || len(rows) != 1 {
		t.Fatalf("ListBundles = %+v, %v", rows, err)
	}
	blobHash := rows[0].BlobHash
	blobPath := filepath.Join(dir, "example.com", "blobs", blobHash)
	if err := os.WriteFile(blobPath, []byte("corrupted body"), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()
	server := &Server{Store: st, Config: cfg}
	outDir := t.TempDir()
	res, _, err := server.pullBundles(ctx, nil, pullBundlesInput{
		Domain: "example.com", Dir: outDir,
	})
	if err != nil {
		t.Fatal(err)
	}
	outcome := decodeOutcome(t, res)
	if outcome == nil || outcome.Status != StatusFailed {
		t.Fatalf("hash mismatch outcome = %+v", outcome)
	}
	if !strings.Contains(outcome.Message, "https://www.example.com/app.js") ||
		!strings.Contains(outcome.Message, blobHash) ||
		!strings.Contains(outcome.Message, "hash") {
		t.Fatalf("hash mismatch message lacks detail: %q", outcome.Message)
	}
	entries, err := os.ReadDir(outDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("hash mismatch wrote output: %v", entries)
	}
}
