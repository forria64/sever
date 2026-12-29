package jobs

import (
	"context"
	"errors"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/forria64/sever/internal/config"
	"github.com/forria64/sever/internal/cve"
	"github.com/forria64/sever/internal/extract"
	"github.com/forria64/sever/internal/fetch"
	"github.com/forria64/sever/internal/gate"
	"github.com/forria64/sever/internal/scope"
	"github.com/forria64/sever/internal/signatures"
	"github.com/forria64/sever/internal/stagekit"
	"github.com/forria64/sever/internal/store"
)

// TestRecordingMinerDormantAndRedirect pins the live-target case at the
// unit seam: an NXDOMAIN crawl error marks the host dormant, and a
// cross-host redirect error lands a dns row.
func TestRecordingMinerDormantAndRedirect(t *testing.T) {
	cfg, err := config.LoadDefault()
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.New(filepath.Join(t.TempDir(), "targets"))
	if err != nil {
		t.Fatal(err)
	}
	configureTestLogLimits(t, st)
	db, err := st.Open(context.Background(), "example.com")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	ctx := context.Background()
	now := time.Now()
	runID, err := db.StartRun(ctx, now)
	if err != nil {
		t.Fatal(err)
	}
	_ = db.UpsertSubdomain(ctx, "dead.example.com", []string{"test"}, now, runID)
	_ = db.UpsertSubdomain(ctx, "docs.example.com", []string{"test"}, now, runID)
	_ = db.UpsertDNS(ctx, "docs.example.com", "A", "192.0.2.10", 0, runID)

	r := &StageRunner{Deps: StageDeps{Config: cfg, Sigs: &signatures.Sets{}, Fetch: fetch.New(fetch.Config{})}}
	m := &recordingMiner{
		db: db, sigs: r.Deps.Sigs, cfg: cfg,
		runID: runID, progress: Progress{Store: db, RunID: runID},
	}

	m.Page(ctx, store.Page{
		Hostname: "dead.example.com", URL: "https://dead.example.com/",
		Error:    "fetching https://dead.example.com/: dial tcp: lookup dead.example.com: no such host",
		NXDomain: true,
	}, extract.Harvested{})
	m.Page(ctx, store.Page{
		Hostname: "docs.example.com", URL: "https://docs.example.com/",
		Error:          "fetching https://docs.example.com/: cross-host redirect: docs.example.com -> docs.google.com",
		RedirectTarget: "docs.google.com",
	}, extract.Harvested{})

	dormant, err := db.DormantHostnames(ctx, 10)
	if err != nil {
		t.Fatal(err)
	}
	if !dormant["dead.example.com"] {
		t.Fatalf("dead host not marked dormant: %v", dormant)
	}
	redirects, err := db.ListDNS(ctx, "redirect", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(redirects) != 1 || redirects[0].Owner != "docs.example.com" ||
		redirects[0].Value != "docs.google.com" {
		t.Fatalf("redirect row wrong: %+v", redirects)
	}
}

// TestSplitGateHostsSkipsDormant pins the resumption rule end to end.
func TestSplitGateHostsSkipsDormant(t *testing.T) {
	decisions := []gate.Decision{
		{Hostname: "live.example.com", Class: gate.ClassCustomer, Action: gate.ActionFull},
		{Hostname: "dead.example.com", Class: gate.ClassCustomer, Action: gate.ActionFull},
	}
	full := stagekit.SplitGateHosts(decisions)
	full = stagekit.DropDormant(full, map[string]bool{"dead.example.com": true})
	if len(full) != 1 || full[0] != "live.example.com" {
		t.Fatalf("dormant host survived the split: %v", full)
	}
}

// TestRecordingMinerTechVersions pins the version-discovery chain at
// the unit seam: tech label, custom field, and asset URL evidence
// written through the Miner seam lands in tech_versions, and the CVE
// stage consumes it as its primary inventory.
func TestRecordingMinerTechVersions(t *testing.T) {
	cfg, err := config.LoadDefault()
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.New(filepath.Join(t.TempDir(), "targets"))
	if err != nil {
		t.Fatal(err)
	}
	configureTestLogLimits(t, st)
	db, err := st.Open(context.Background(), "example.com")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	ctx := context.Background()
	now := time.Now()
	runID, err := db.StartRun(ctx, now)
	if err != nil {
		t.Fatal(err)
	}

	r := &StageRunner{Deps: StageDeps{Config: cfg, Sigs: &signatures.Sets{}, Fetch: fetch.New(fetch.Config{})}}
	m := &recordingMiner{
		db: db, sigs: r.Deps.Sigs, cfg: cfg,
		runID: runID, progress: Progress{Store: db, RunID: runID},
	}

	m.TechVersion(ctx, store.TechVersion{
		Product: "next", Version: "13.4.1",
		Source: extract.TechVersionSourceTechRegex, SourceURL: "https://example.com/",
	})
	m.TechVersion(ctx, store.TechVersion{
		Product: "php", Version: "8.2.1",
		Source: extract.TechVersionSourceCustomField, SourceURL: "https://example.com/",
	})
	m.TechVersion(ctx, store.TechVersion{
		Product: "jquery", Version: "3.6.0",
		Source: extract.TechVersionSourceAssetURL, SourceURL: "https://example.com/app.js",
	})
	// Repeated evidence from a different page keeps its own row: the
	// primary key carries source_url, so distinct provenance is
	// distinct evidence and only identical keys collapse.
	m.TechVersion(ctx, store.TechVersion{
		Product: "next", Version: "13.4.1",
		Source: extract.TechVersionSourceTechRegex, SourceURL: "https://example.com/page2",
	})

	rows, err := db.ListTechVersions(ctx, "", 100)
	if err != nil {
		t.Fatalf("ListTechVersions: %v", err)
	}
	if len(rows) != 4 {
		t.Fatalf("tech_versions rows %d, want 4: %+v", len(rows), rows)
	}
	products := map[string]string{}
	for _, row := range rows {
		products[row.Product] = row.Version
	}
	if products["next"] != "13.4.1" || products["php"] != "8.2.1" || products["jquery"] != "3.6.0" {
		t.Fatalf("wrong decomposition rows: %v", products)
	}

	// The pass-side dedupe collapses the four rows to three products.
	seen := map[string]bool{}
	var inputs []cve.ProductInput
	for _, row := range rows {
		key := row.Product + "\x00" + row.Version
		if seen[key] {
			continue
		}
		seen[key] = true
		inputs = append(inputs, cve.ProductInput{
			Product: row.Product, Version: row.Version, Source: "tech_version",
		})
	}
	if len(inputs) != 3 {
		t.Fatalf("pass-side dedupe produced %d inputs, want 3", len(inputs))
	}
}

// TestExpandASNSSkipsProxyEdges pins the reverse-sweep contract: an
// ASN whose attributed IPs are all proxy edges (Cloudflare-class) must
// skip the RIPEstat fetch and PTR sweep entirely - the edge serves
// millions of unrelated domains, so its PTR space is noise - while an
// ASN with at least one non-proxied IP still expands.
func TestExpandASNSSkipsProxyEdges(t *testing.T) {
	cfg, err := config.LoadDefault()
	if err != nil {
		t.Fatal(err)
	}
	// A zero RIPEstat pace so the swept ASN hits the network immediately
	// in tests; the proxy-only case must return without any fetch.
	cfg.IP.RipestatPaceSeconds = 0
	cfg.IP.RipestatTimeoutSeconds = 1
	cfg.IP.SweepDeadlineSeconds = 1
	st, err := store.New(filepath.Join(t.TempDir(), "targets"))
	if err != nil {
		t.Fatal(err)
	}
	configureTestLogLimits(t, st)
	db, err := st.Open(context.Background(), "example.com")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	ctx := context.Background()
	now := time.Now()
	runID, err := db.StartRun(ctx, now)
	if err != nil {
		t.Fatal(err)
	}
	progress := Progress{Store: db, RunID: runID}

	// Proxy-only ASN 64512: both IPs proxied, must skip.
	if err := db.UpsertIPRecord(ctx, store.IPRecord{
		IP: "192.0.2.53", ASN: 64512, Prefix: "192.0.2.0/24", Proxied: true,
	}, runID); err != nil {
		t.Fatal(err)
	}
	if err := db.UpsertIPRecord(ctx, store.IPRecord{
		IP: "192.0.2.54", ASN: 64512, Prefix: "192.0.2.0/24", Proxied: true,
	}, runID); err != nil {
		t.Fatal(err)
	}
	// Non-proxied ASN 64513: must expand. The RIPEstat fetch fails
	// against the failing-transport client below, which the stage
	// treats fail-soft - the assertion is the sweep attempt, not
	// success, and no real network I/O happens in this test.
	if err := db.UpsertIPRecord(ctx, store.IPRecord{
		IP: "192.0.2.99", ASN: 64513, Prefix: "192.0.2.0/24", Proxied: false,
	}, runID); err != nil {
		t.Fatal(err)
	}

	// fetch.New builds a live transport; tests never touch the network,
	// so wrap a transport that records every attempted URL and fails
	// immediately, making a RIPEstat attempt identifiable.
	transport := &recordingFailTransport{}
	blackHole := fetch.New(fetch.Config{})
	blackHole.HTTP.Transport = transport

	r := &StageRunner{Deps: StageDeps{Config: cfg, Sigs: &signatures.Sets{}, Fetch: blackHole}}
	var expandedNames []string
	if err := r.expandASNs(ctx, db, progress, &expandedNames); err != nil {
		t.Fatalf("expandASNs: %v", err)
	}

	// The proxy-only ASN must have contributed nothing: no expansion
	// activity, no sweep attempt, and (since the skip is silent by
	// design) no log row. The recording transport makes any RIPEstat
	// attempt observable.
	requests := transport.URLs()
	if len(requests) != 1 || !strings.Contains(requests[0], "resource=AS64513") {
		t.Fatalf("RIPEstat requests = %v, want only the non-proxy ASN", requests)
	}
	events, _, err := db.ListLogEvents(ctx, store.LogFilter{ServerRunID: &runID, Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	for _, ev := range events {
		if strings.Contains(ev.Event, "expansion") || strings.Contains(ev.Event, "reverse sweep") {
			t.Fatalf("proxy-only ASN must stay silent, got %q", ev.Event)
		}
	}
	if len(expandedNames) != 0 {
		t.Fatalf("proxy-only ASN expanded %d names", len(expandedNames))
	}
}

func newBlobRecordingMiner(
	t *testing.T, includes []string, budget int64,
) (*store.DB, *recordingMiner, context.Context) {
	t.Helper()
	cfg, err := config.LoadDefault()
	if err != nil {
		t.Fatal(err)
	}
	if budget > 0 {
		cfg.Storage.MaxBlobBytesPerTarget = budget
	}
	matcher, err := scope.Parse(includes, nil, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.New(filepath.Join(t.TempDir(), "targets"))
	if err != nil {
		t.Fatal(err)
	}
	configureTestLogLimits(t, st)
	ctx := t.Context()
	db, err := st.Open(ctx, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	runID, err := db.StartRun(ctx, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	miner := &recordingMiner{
		db: db, matcher: matcher, sigs: &signatures.Sets{},
		cfg: cfg, runID: runID, progress: Progress{Store: db, RunID: runID},
	}
	return db, miner, ctx
}

func TestRecordingMinerStoresBodiesByScopeStatusAndTruncation(t *testing.T) {
	db, miner, ctx := newBlobRecordingMiner(t, []string{"www.example.com"}, 1<<20)
	miner.Bundle(ctx, "https://www.example.com/app.js", "www.example.com",
		[]byte("first body"), http.StatusOK, false, "")
	miner.Bundle(ctx, "https://cdn.example.com/app.js", "cdn.example.com",
		[]byte("other host"), http.StatusOK, false, "")
	miner.Bundle(ctx, "https://www.example.com/404.js", "www.example.com",
		[]byte("not found body"), http.StatusNotFound, false, "")
	miner.Bundle(ctx, "https://www.example.com/trunc.js", "www.example.com",
		[]byte("truncated body"), http.StatusOK, true, "")

	rows, err := db.ListBundles(ctx, "", 10)
	if err != nil || len(rows) != 4 {
		t.Fatalf("ListBundles = %+v, %v", rows, err)
	}
	byURL := map[string]store.Bundle{}
	for _, row := range rows {
		byURL[row.URL] = row
	}
	stored := byURL["https://www.example.com/app.js"]
	if stored.BlobHash == "" {
		t.Fatalf("in-scope 2xx body not stored: %+v", stored)
	}
	if body, err := db.ReadBlob(stored.BlobHash); err != nil || string(body) != "first body" {
		t.Fatalf("stored body = %q, %v", body, err)
	}
	for _, url := range []string{
		"https://cdn.example.com/app.js",
		"https://www.example.com/404.js",
		"https://www.example.com/trunc.js",
	} {
		if byURL[url].BlobHash != "" {
			t.Fatalf("out-of-policy bundle stored blob: %+v", byURL[url])
		}
		if byURL[url].BodyHash == "" {
			t.Fatalf("observed body hash missing: %+v", byURL[url])
		}
	}
}

func TestRecordingMinerSourceMapScopeGate(t *testing.T) {
	db, miner, ctx := newBlobRecordingMiner(t, []string{"www.example.com"}, 1<<20)
	body := []byte(`{"version":3}`)
	miner.SourceMap(ctx, store.SourceMap{
		BundleURL:  "https://cdn.example.com/app.js",
		MapURL:     "https://cdn.example.com/app.js.map",
		StatusCode: http.StatusOK,
	}, body)
	miner.SourceMap(ctx, store.SourceMap{
		BundleURL:  "https://www.example.com/app.js",
		MapURL:     "https://www.example.com/app.js.map",
		StatusCode: http.StatusOK,
	}, body)
	maps, err := db.ListSourceMaps(ctx, 10)
	if err != nil || len(maps) != 2 {
		t.Fatalf("ListSourceMaps = %+v, %v", maps, err)
	}
	for _, row := range maps {
		switch row.BundleURL {
		case "https://cdn.example.com/app.js":
			if row.BlobHash != "" {
				t.Fatalf("out-of-scope map stored blob: %+v", row)
			}
		case "https://www.example.com/app.js":
			if row.BlobHash == "" {
				t.Fatalf("in-scope map missing blob: %+v", row)
			}
		default:
			t.Fatalf("unexpected map row: %+v", row)
		}
	}
}

func TestRecordingMinerReplacesBundlesAndMapsAndCleansOldBlobs(t *testing.T) {
	db, miner, ctx := newBlobRecordingMiner(t, nil, 1<<20)
	miner.Bundle(ctx, "https://www.example.com/app.js", "www.example.com",
		[]byte("old bundle"), http.StatusOK, false, "")
	rows, err := db.ListBundles(ctx, "", 10)
	if err != nil || len(rows) != 1 {
		t.Fatalf("ListBundles = %+v, %v", rows, err)
	}
	oldHash := rows[0].BlobHash
	miner.Bundle(ctx, "https://www.example.com/app.js", "www.example.com",
		[]byte("new bundle"), http.StatusOK, false, "")
	rows, err = db.ListBundles(ctx, "", 10)
	if err != nil || len(rows) != 1 {
		t.Fatalf("ListBundles after replace = %+v, %v", rows, err)
	}
	if rows[0].BlobHash == oldHash {
		t.Fatalf("bundle body was not replaced: %+v", rows[0])
	}
	replacedHash := rows[0].BlobHash
	if err := db.CheckBlob(oldHash); err == nil {
		t.Fatal("old bundle blob survived replacement")
	}
	miner.Bundle(ctx, "https://www.example.com/app.js", "www.example.com",
		nil, 0, false, "fetch failed")
	rows, err = db.ListBundles(ctx, "", 10)
	if err != nil || len(rows) != 1 {
		t.Fatalf("ListBundles after failure = %+v, %v", rows, err)
	}
	if rows[0].BlobHash != replacedHash || rows[0].Error != "fetch failed" {
		t.Fatalf("failed fetch must preserve last good blob: %+v", rows[0])
	}
	if err := db.CheckBlob(replacedHash); err != nil {
		t.Fatalf("last good blob missing after failed fetch: %v", err)
	}

	miner.SourceMap(ctx, store.SourceMap{
		BundleURL:  "https://www.example.com/app.js",
		MapURL:     "https://www.example.com/app.js.map",
		StatusCode: http.StatusOK,
	}, []byte(`{"version":3}`))
	maps, err := db.ListSourceMaps(ctx, 10)
	if err != nil || len(maps) != 1 || maps[0].BlobHash == "" {
		t.Fatalf("external map not stored: %+v, %v", maps, err)
	}
	mapHash := maps[0].BlobHash
	miner.SourceMap(ctx, store.SourceMap{
		BundleURL:  "https://www.example.com/app.js",
		MapURL:     "https://www.example.com/app.js.map",
		StatusCode: http.StatusNotFound,
	}, []byte("not found"))
	maps, err = db.ListSourceMaps(ctx, 10)
	if err != nil || len(maps) != 1 {
		t.Fatalf("ListSourceMaps after non-2xx = %+v, %v", maps, err)
	}
	if maps[0].BlobHash != mapHash {
		t.Fatalf("non-2xx map must preserve last good blob: %+v", maps[0])
	}
	if err := db.CheckBlob(mapHash); err != nil {
		t.Fatalf("last good map blob missing after non-2xx: %v", err)
	}
	miner.SourceMap(ctx, store.SourceMap{
		BundleURL: "https://www.example.com/app.js",
	}, []byte(`{"version":3}`))
	maps, err = db.ListSourceMaps(ctx, 10)
	if err != nil || len(maps) != 1 {
		t.Fatalf("ListSourceMaps after inline = %+v, %v", maps, err)
	}
	if maps[0].BlobHash == "" || maps[0].MapURL != "" {
		t.Fatalf("inline map not stored: %+v", maps[0])
	}
	inlineHash := maps[0].BlobHash
	miner.SourceMapAbsent(ctx, "https://www.example.com/app.js")
	maps, err = db.ListSourceMaps(ctx, 10)
	if err != nil || len(maps) != 0 {
		t.Fatalf("absent map row survived: %+v, %v", maps, err)
	}
	if err := db.CheckBlob(inlineHash); err == nil {
		t.Fatal("inline map blob survived absent callback")
	}
}

func TestRecordingMinerSourceMapAbsentKeepsPriorStoredMap(t *testing.T) {
	db, miner, ctx := newBlobRecordingMiner(t, nil, 1<<20)
	miner.SourceMap(ctx, store.SourceMap{
		BundleURL:  "https://www.example.com/app.js",
		MapURL:     "https://www.example.com/app.js.map",
		StatusCode: http.StatusOK,
	}, []byte(`{"version":3}`))
	maps, err := db.ListSourceMaps(ctx, 10)
	if err != nil || len(maps) != 1 || maps[0].BlobHash == "" {
		t.Fatalf("prior stored map missing: %+v, %v", maps, err)
	}
	miner.SourceMapAbsent(ctx, "https://www.example.com/app.js")
	maps, err = db.ListSourceMaps(ctx, 10)
	if err != nil || len(maps) != 0 {
		t.Fatalf("proved-absent callback must remove the stored map: %+v, %v", maps, err)
	}
}

func TestRecordingMinerBudgetSkipsBodyAndLogsOnce(t *testing.T) {
	db, miner, ctx := newBlobRecordingMiner(t, nil, 4)
	miner.Bundle(ctx, "https://www.example.com/a.js", "www.example.com",
		[]byte("too large for budget"), http.StatusOK, false, "")
	miner.Bundle(ctx, "https://www.example.com/b.js", "www.example.com",
		[]byte("also too large"), http.StatusOK, false, "")
	rows, err := db.ListBundles(ctx, "", 10)
	if err != nil || len(rows) != 2 {
		t.Fatalf("ListBundles = %+v, %v", rows, err)
	}
	for _, row := range rows {
		if row.BlobHash != "" || row.BodyHash == "" {
			t.Fatalf("budget skip row wrong: %+v", row)
		}
	}
	events, _, err := db.ListLogEvents(ctx, store.LogFilter{ServerRunID: &miner.runID, Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	warnings := 0
	for _, event := range events {
		if strings.HasSuffix(event.Event, "blob storage budget reached") {
			warnings++
		}
	}
	if warnings != 1 {
		t.Fatalf("budget warnings = %d, want 1: %+v", warnings, events)
	}
}

// failingRoundTripper fails every request without network I/O: the
// tests that use it never leave the process.
type failingRoundTripper struct{}

func (failingRoundTripper) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("network access is forbidden in tests")
}

type recordingFailTransport struct {
	mu   sync.Mutex
	urls []string
}

func (t *recordingFailTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	t.mu.Lock()
	t.urls = append(t.urls, req.URL.String())
	t.mu.Unlock()
	return nil, errors.New("network access is forbidden in tests")
}

func (t *recordingFailTransport) URLs() []string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return append([]string(nil), t.urls...)
}
