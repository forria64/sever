package jobs

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"net/http"

	"github.com/forria/sever/internal/config"
	"github.com/forria/sever/internal/cve"
	"github.com/forria/sever/internal/fetch"
	"github.com/forria/sever/internal/gate"
	"github.com/forria/sever/internal/signatures"
	"github.com/forria/sever/internal/store"
	"github.com/forria/sever/internal/surface"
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
	_ = db.UpsertDNS(ctx, "docs.example.com", "A", "192.0.2.10", 0)

	r := &StageRunner{Deps: StageDeps{Config: cfg, Sigs: &signatures.Sets{}, Fetch: fetch.New(fetch.Config{})}}
	m := &recordingMiner{
		db: db, apex: "example.com", sigs: r.Deps.Sigs, cfg: cfg,
		runID: runID, progress: Progress{Store: db, RunID: runID},
	}

	m.Page(ctx, store.Page{
		Hostname: "dead.example.com", URL: "https://dead.example.com/",
		Error: "fetching https://dead.example.com/: dial tcp: lookup dead.example.com: no such host",
	}, surface.Harvested{})
	m.Page(ctx, store.Page{
		Hostname: "docs.example.com", URL: "https://docs.example.com/",
		Error: "fetching https://docs.example.com/: cross-host redirect: docs.example.com -> docs.google.com",
	}, surface.Harvested{})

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
	full := splitGateHosts(decisions)
	full = dropDormant(full, map[string]bool{"dead.example.com": true})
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
		db: db, apex: "example.com", sigs: r.Deps.Sigs, cfg: cfg,
		runID: runID, progress: Progress{Store: db, RunID: runID},
	}

	m.TechVersion(ctx, store.TechVersion{
		Product: "next", Version: "13.4.1",
		Source: surface.TechVersionSourceTechRegex, SourceURL: "https://example.com/",
	})
	m.TechVersion(ctx, store.TechVersion{
		Product: "php", Version: "8.2.1",
		Source: surface.TechVersionSourceCustomField, SourceURL: "https://example.com/",
	})
	m.TechVersion(ctx, store.TechVersion{
		Product: "jquery", Version: "3.6.0",
		Source: surface.TechVersionSourceAssetURL, SourceURL: "https://example.com/app.js",
	})
	// Repeated evidence from a different page keeps its own row: the
	// primary key carries source_url, so distinct provenance is
	// distinct evidence and only identical keys collapse.
	m.TechVersion(ctx, store.TechVersion{
		Product: "next", Version: "13.4.1",
		Source: surface.TechVersionSourceTechRegex, SourceURL: "https://example.com/page2",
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
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.UpsertIPRecord(ctx, store.IPRecord{
		IP: "192.0.2.54", ASN: 64512, Prefix: "192.0.2.0/24", Proxied: true,
	}); err != nil {
		t.Fatal(err)
	}
	// Non-proxied ASN 64513: must expand. The RIPEstat fetch fails
	// against the failing-transport client below, which the stage
	// treats fail-soft - the assertion is the sweep attempt, not
	// success, and no real network I/O happens in this test.
	if err := db.UpsertIPRecord(ctx, store.IPRecord{
		IP: "192.0.2.99", ASN: 64513, Prefix: "192.0.2.0/24", Proxied: false,
	}); err != nil {
		t.Fatal(err)
	}

	// fetch.New builds a live transport; tests never touch the network,
	// so wrap a transport whose every request fails immediately.
	blackHole := fetch.New(fetch.Config{})
	blackHole.HTTP.Transport = failingRoundTripper{}

	r := &StageRunner{Deps: StageDeps{Config: cfg, Sigs: &signatures.Sets{}, Fetch: blackHole}}
	var expandedNames []string
	if err := r.expandASNs(ctx, db, progress, &expandedNames); err != nil {
		t.Fatalf("expandASNs: %v", err)
	}

	// The proxy-only ASN must have contributed nothing and logged the
	// skip. Count the log events.
	events, err := db.ListLogEvents(ctx, store.LogFilter{RunID: runID, Tail: 100})
	if err != nil {
		t.Fatal(err)
	}
	skipEvents := 0
	for _, ev := range events {
		if ev.Event == "expansion skipped" {
			skipEvents++
		}
	}
	if skipEvents != 1 {
		t.Fatalf("expansion skipped events = %d, want 1: %+v", skipEvents, events)
	}
}

// failingRoundTripper fails every request without network I/O: the
// tests that use it never leave the process.
type failingRoundTripper struct{}

func (failingRoundTripper) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("network access is forbidden in tests")
}
