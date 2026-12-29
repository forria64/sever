package store

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestStoreBundlePreservesExistingBlobWhenWriteSkipped(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	first := []byte("first bundle body")
	second := []byte("second bundle body")
	if stored, err := db.StoreBundle(ctx, Bundle{
		URL: "https://example.com/app.js", BundleHost: "example.com", StatusCode: 200,
	}, first, true, 1<<20, 1); err != nil || !stored {
		t.Fatalf("first StoreBundle = %v, %v", stored, err)
	}
	stored, err := db.StoreBundle(ctx, Bundle{
		URL: "https://example.com/app.js", BundleHost: "example.com", StatusCode: 200,
	}, second, true, 1, 2)
	if err != nil || stored {
		t.Fatalf("budget-skipped StoreBundle = %v, %v", stored, err)
	}
	assets, err := db.ListStoredAssets(ctx, "", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(assets) != 1 || assets[0].BlobHash != HashBlob(first) {
		t.Fatalf("stored assets = %+v, want original blob", assets)
	}
	if body, err := db.ReadBlob(HashBlob(first)); err != nil || string(body) != string(first) {
		t.Fatalf("original blob = %q, %v", body, err)
	}
	if _, err := os.Stat(filepath.Join(db.blobsDir, HashBlob(second))); !os.IsNotExist(err) {
		t.Fatalf("skipped blob exists: %v", err)
	}
}

func TestStoreSourceMapPreservesExistingBlobWhenWriteSkipped(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	first := []byte("first map body")
	second := []byte("second map body")
	record := SourceMap{
		BundleURL: "https://example.com/app.js", MapURL: "https://example.com/app.js.map",
		StatusCode: 200,
	}
	if stored, err := db.StoreSourceMap(ctx, record, first, true, 1<<20, 1); err != nil || !stored {
		t.Fatalf("first StoreSourceMap = %v, %v", stored, err)
	}
	stored, err := db.StoreSourceMap(ctx, record, second, true, 1, 2)
	if err != nil || stored {
		t.Fatalf("budget-skipped StoreSourceMap = %v, %v", stored, err)
	}
	maps, err := db.ListSourceMaps(ctx, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(maps) != 1 || maps[0].BlobHash != HashBlob(first) {
		t.Fatalf("source maps = %+v, want original blob", maps)
	}
}

func TestSourceMapErrorDoesNotRestampPreservedBlob(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	record := SourceMap{
		BundleURL: "https://example.com/app.js", MapURL: "https://example.com/app.js.map",
		StatusCode: 200,
	}
	if stored, err := db.StoreSourceMap(ctx, record, []byte("map body"), true, 1<<20, 1); err != nil || !stored {
		t.Fatalf("first StoreSourceMap = %v, %v", stored, err)
	}
	failed := record
	failed.Error = "decode failed"
	if stored, err := db.StoreSourceMap(ctx, failed, nil, false, 1<<20, 2); err != nil || stored {
		t.Fatalf("failed StoreSourceMap = %v, %v", stored, err)
	}
	if stored, err := db.StoreSourceMap(ctx, failed, nil, false, 1<<20, 3); err != nil || stored {
		t.Fatalf("repeat failed StoreSourceMap = %v, %v", stored, err)
	}
	var changed int64
	var blobHash string
	if err := db.db.QueryRow(
		`SELECT last_changed_run_id, blob_hash FROM js_source_maps WHERE bundle_url = ?`,
		record.BundleURL).Scan(&changed, &blobHash); err != nil {
		t.Fatal(err)
	}
	if blobHash != HashBlob([]byte("map body")) {
		t.Fatalf("blob hash = %q, want preserved hash", blobHash)
	}
	if changed != 2 {
		t.Fatalf("last_changed_run_id = %d, want 2 (unchanged error must not restamp)", changed)
	}
}

func TestSetSubdomainIPsDedupesAndPreservesLiveRun(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	host := "api.example.com"
	now := time.Now()
	if err := db.UpsertSubdomain(ctx, host, []string{"test"}, now, 1); err != nil {
		t.Fatal(err)
	}
	if err := db.SetSubdomainIPs(ctx, host, []string{"192.0.2.1", "192.0.2.1", "192.0.2.2"}, 1); err != nil {
		t.Fatalf("SetSubdomainIPs with duplicates: %v", err)
	}
	var count int
	if err := db.db.QueryRow(`SELECT COUNT(*) FROM host_ips WHERE hostname = ?`, host).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 2 {
		t.Fatalf("host_ips rows = %d, want 2", count)
	}
	if err := db.SetSubdomainIPs(ctx, host, nil, 2); err != nil {
		t.Fatal(err)
	}
	var live int64
	if err := db.db.QueryRow(`SELECT live_run_id FROM subdomains WHERE hostname = ?`, host).Scan(&live); err != nil {
		t.Fatal(err)
	}
	if live != 1 {
		t.Fatalf("live_run_id after empty resolution = %d, want 1", live)
	}
	if err := db.SetSubdomainIPs(ctx, host, []string{"192.0.2.3"}, 3); err != nil {
		t.Fatal(err)
	}
	if err := db.db.QueryRow(`SELECT live_run_id FROM subdomains WHERE hostname = ?`, host).Scan(&live); err != nil {
		t.Fatal(err)
	}
	if live != 1 {
		t.Fatalf("live_run_id moved to %d, want original 1", live)
	}
}

func TestUpsertParamAndIDShapeBackfillHostname(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	if err := db.UpsertParam(ctx, PageParam{
		Name: "q", Location: "query", SourceURL: "https://api.example.com/search",
	}, 1); err != nil {
		t.Fatal(err)
	}
	if err := db.UpsertIDShape(ctx, PageIDShape{
		Shape: "uuid", Prefix: "", SourceURL: "https://api.example.com/users",
	}, 1); err != nil {
		t.Fatal(err)
	}
	var paramHost, shapeHost string
	if err := db.db.QueryRow(`SELECT hostname FROM params WHERE name = 'q'`).Scan(&paramHost); err != nil {
		t.Fatal(err)
	}
	if err := db.db.QueryRow(`SELECT hostname FROM id_shapes WHERE shape = 'uuid'`).Scan(&shapeHost); err != nil {
		t.Fatal(err)
	}
	if paramHost != "api.example.com" || shapeHost != "api.example.com" {
		t.Fatalf("backfilled hostnames = %q/%q", paramHost, shapeHost)
	}
}

func TestDetailGroupsZeroLimitMeansUnbounded(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	if err := db.UpsertDNS(ctx, "api.example.com", "A", "203.0.113.5", 0, 1); err != nil {
		t.Fatal(err)
	}
	hostGroups, err := db.HostDetailGroups(ctx, "api.example.com", DetailQuery{Limit: 0})
	if err != nil {
		t.Fatal(err)
	}
	if !containsGroup(hostGroups, "DNS") {
		t.Fatalf("host groups with zero limit = %+v", hostGroups)
	}
	ipGroups, err := db.IPDetailGroups(ctx, "203.0.113.5", DetailQuery{Limit: 0})
	if err != nil {
		t.Fatal(err)
	}
	if !containsGroup(ipGroups, "DNS references") {
		t.Fatalf("ip groups with zero limit = %+v", ipGroups)
	}
}

func containsGroup(groups []DetailGroup, name string) bool {
	for _, group := range groups {
		if group.Name == name && len(group.Rows) > 0 {
			return true
		}
	}
	return false
}

func TestAddLogEventDerivesScopeFromStoredAllowlist(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	if err := db.SetScope(ctx, []ScopeEntry{
		{Entry: "*.example.com", Kind: "wildcard", Mode: "include"},
	}, 1); err != nil {
		t.Fatal(err)
	}
	runID, err := db.StartRun(ctx, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if err := db.AddLogEvent(ctx, runID, now, "discovery", "info", "api.example.com", "in scope", "ok"); err != nil {
		t.Fatal(err)
	}
	if err := db.AddLogEvent(ctx, runID, now, "discovery", "warn", "other.example.org", "out of scope", "no"); err != nil {
		t.Fatal(err)
	}
	events, _, err := db.ListLogEvents(ctx, LogFilter{ServerRunID: &runID, Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, event := range events {
		got[event.Host] = event.Scope
	}
	if got["api.example.com"] != LogScopeInScope || got["other.example.org"] != LogScopeOutOfScope {
		t.Fatalf("derived scopes = %+v", got)
	}
}

func TestAppendLogEventByteCapCountsRefsAndEnvelope(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	db.logLimits.MaxEntryBytes = 34
	base := LogAppend{
		Source: LogSourceAgent, TS: time.Now(), Phase: LogPhaseTest,
		Target: "api.example.com", Event: "e", Observed: "o", Scope: LogScopeInScope,
	}
	if _, err := db.AppendLogEvent(ctx, base); err != nil {
		t.Fatalf("entry at cap rejected: %v", err)
	}
	over := base
	over.Observed = "oo"
	if _, err := db.AppendLogEvent(ctx, over); err == nil {
		t.Fatal("entry one byte over cap accepted")
	}
	base.Refs = []LogRef{{Kind: "url", Value: "https://x"}}
	if _, err := db.AppendLogEvent(ctx, base); err == nil {
		t.Fatal("entry over byte cap with refs accepted")
	}
}
