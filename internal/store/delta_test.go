package store

import (
	"context"
	"strings"
	"testing"
	"time"
)

// TestStoredBundleBodyChangeReportsDelta pins the blob-aware bundle
// write: a real body hash change stamps last_changed_run_id and
// surfaces bundle_changed in the next run's delta.
func TestStoredBundleBodyChangeReportsDelta(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	run1, err := db.StartRun(ctx, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	bundle := Bundle{
		URL: "https://example.com/app.js", BundleHost: "example.com", StatusCode: 200,
	}
	if _, err := db.StoreBundle(ctx, bundle, []byte("first body"), true, 1<<20, run1); err != nil {
		t.Fatal(err)
	}
	run2, err := db.StartRun(ctx, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.StoreBundle(ctx, bundle, []byte("second body"), true, 1<<20, run2); err != nil {
		t.Fatal(err)
	}
	rows, err := db.ListDelta(ctx, run2, "bundle_changed", "", 10)
	if err != nil {
		t.Fatalf("ListDelta: %v", err)
	}
	if len(rows) != 1 || rows[0].Key != bundle.URL {
		t.Fatalf("bundle_changed rows wrong: %+v", rows)
	}
}

// TestDeltaStampContract pins the provenance rules the delta section
// reads: inserts stamp first_run_id, conflicts keep it, hash or status
// movement stamps last_changed_run_id, no-op rewrites do not, and
// zero-stamp (pre-tracking) rows never appear in ListDelta. Queries
// run chronologically because last_changed_run_id carries only the
// most recent change: a later run's stamp overwrites an earlier one.
func TestDeltaStampContract(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	now := time.Now()

	if err := db.UpsertSubdomain(ctx, "new.example.com", []string{"crt.sh"}, now, 2); err != nil {
		t.Fatalf("UpsertSubdomain: %v", err)
	}
	page := Page{Hostname: "example.com", URL: "https://example.com/", StatusCode: 200, BodyHash: "h1"}
	if err := db.UpsertPage(ctx, page, 2); err != nil {
		t.Fatalf("UpsertPage: %v", err)
	}
	bundle := Bundle{URL: "https://example.com/a.js", BundleHost: "example.com", StatusCode: 200}
	if _, err := db.StoreBundle(ctx, bundle, []byte("body one"), false, 1<<20, 2); err != nil {
		t.Fatalf("StoreBundle: %v", err)
	}

	rows, err := db.ListDelta(ctx, 2, "", "", 100)
	if err != nil {
		t.Fatalf("ListDelta run 2: %v", err)
	}
	if len(rows) != 3 {
		t.Fatalf("run 2 delta = %+v, want subdomain, page_new, bundle_new", rows)
	}
	seen := map[string]bool{}
	for _, row := range rows {
		seen[row.Kind] = true
	}
	if !seen["subdomain"] || !seen["page_new"] || !seen["bundle_new"] {
		t.Fatalf("run 2 kinds wrong: %+v", rows)
	}

	// Run 3: a cosmetic page rewrite must not stamp, a hash change
	// must, a bundle status flip must, new secrets, endpoints, and
	// takeover candidates report, no-op takeover rewrites must not.
	same := page
	same.Title = "renamed"
	if err := db.UpsertPage(ctx, same, 3); err != nil {
		t.Fatalf("UpsertPage cosmetic: %v", err)
	}
	changed := page
	changed.BodyHash = "h2"
	if err := db.UpsertPage(ctx, changed, 3); err != nil {
		t.Fatalf("UpsertPage changed: %v", err)
	}
	flipped := bundle
	flipped.StatusCode = 403
	if _, err := db.StoreBundle(ctx, flipped, []byte("body two"), false, 1<<20, 3); err != nil {
		t.Fatalf("StoreBundle status flip: %v", err)
	}
	if err := db.UpsertSubdomain(ctx, "new.example.com", []string{"otx"}, now, 3); err != nil {
		t.Fatalf("UpsertSubdomain re-seen: %v", err)
	}
	if err := db.UpsertSecret(ctx, "github_token", "ghp_ABCDEFGH", "https://example.com/a.js", "fixed", 3); err != nil {
		t.Fatalf("UpsertSecret: %v", err)
	}
	if err := db.UpsertEndpoint(ctx, "/api/v1/users", "https://example.com/a.js", true, 3); err != nil {
		t.Fatalf("UpsertEndpoint: %v", err)
	}
	candidate := Takeover{Hostname: "gone.example.com", CNAMETarget: "lost.example.com", Viability: "viable"}
	if err := db.UpsertTakeover(ctx, candidate, 3); err != nil {
		t.Fatalf("UpsertTakeover: %v", err)
	}
	noop := candidate
	noop.Evidence = "rewritten"
	if err := db.UpsertTakeover(ctx, noop, 3); err != nil {
		t.Fatalf("UpsertTakeover no-op: %v", err)
	}

	rows, err = db.ListDelta(ctx, 3, "", "", 100)
	if err != nil {
		t.Fatalf("ListDelta run 3: %v", err)
	}
	counts := map[string]int{}
	for _, row := range rows {
		counts[row.Kind]++
	}
	if counts["subdomain"] != 0 {
		t.Fatalf("re-seen subdomain must keep its origin run: %+v", rows)
	}
	if counts["page_new"] != 0 {
		t.Fatalf("run 3 did not insert the page: %+v", rows)
	}
	if counts["page_changed"] != 1 {
		t.Fatalf("hash change must stamp exactly once: %+v", rows)
	}
	if counts["bundle_changed"] != 1 {
		t.Fatalf("status flip must stamp bundle changed: %+v", rows)
	}
	if counts["secret"] != 1 {
		t.Fatalf("secret must report once: %+v", rows)
	}
	if counts["endpoint"] != 1 {
		t.Fatalf("endpoint must report for run 3: %+v", rows)
	}
	if counts["takeover_new"] != 1 {
		t.Fatalf("candidate must report for run 3: %+v", rows)
	}
	if counts["takeover_changed"] != 0 {
		t.Fatalf("no-op rewrite must not stamp changed: %+v", rows)
	}

	// Run 4: the error overwrite, confidence change, and scope change
	// are real changes and each stamps once.
	failed := page
	failed.BodyHash = ""
	if err := db.UpsertPage(ctx, failed, 4); err != nil {
		t.Fatalf("UpsertPage error overwrite: %v", err)
	}
	if err := db.UpsertSecret(ctx, "github_token", "ghp_ABCDEFGH", "https://example.com/a.js", "likely", 4); err != nil {
		t.Fatalf("UpsertSecret changed confidence: %v", err)
	}
	if err := db.UpsertEndpoint(ctx, "/api/v1/users", "https://example.com/a.js", false, 4); err != nil {
		t.Fatalf("UpsertEndpoint changed scope: %v", err)
	}
	rows, err = db.ListDelta(ctx, 4, "", "", 100)
	if err != nil {
		t.Fatalf("ListDelta run 4: %v", err)
	}
	counts = map[string]int{}
	for _, row := range rows {
		counts[row.Kind]++
	}
	for _, kind := range []string{"endpoint_changed", "page_changed", "secret_changed"} {
		if counts[kind] != 1 {
			t.Fatalf("run 4 must stamp %s once: %+v", kind, rows)
		}
	}

	// Run 5: the confirmed flip reports with viability in the detail.
	confirmed := candidate
	confirmed.Confirmed = true
	if err := db.UpsertTakeover(ctx, confirmed, 5); err != nil {
		t.Fatalf("UpsertTakeover confirmed: %v", err)
	}
	rows, err = db.ListDelta(ctx, 5, "", "", 100)
	if err != nil {
		t.Fatalf("ListDelta run 5: %v", err)
	}
	if len(rows) != 1 || rows[0].Kind != "takeover_changed" {
		t.Fatalf("run 5 delta wrong: %+v", rows)
	}
	if !strings.Contains(rows[0].Detail, "confirmed") ||
		!strings.Contains(rows[0].Detail, "viable") {
		t.Fatalf("takeover detail must carry viability and confirmation: %q", rows[0].Detail)
	}

	// Run 6: identical re-finds and no-op overwrites must not stamp.
	if err := db.UpsertPage(ctx, failed, 6); err != nil {
		t.Fatalf("UpsertPage no-op: %v", err)
	}
	if err := db.UpsertSecret(ctx, "github_token", "ghp_ABCDEFGH", "https://example.com/a.js", "likely", 6); err != nil {
		t.Fatalf("UpsertSecret no-op: %v", err)
	}
	if err := db.UpsertEndpoint(ctx, "/api/v1/users", "https://example.com/a.js", false, 6); err != nil {
		t.Fatalf("UpsertEndpoint no-op: %v", err)
	}
	rows, err = db.ListDelta(ctx, 6, "", "", 100)
	if err != nil {
		t.Fatalf("ListDelta run 6: %v", err)
	}
	if len(rows) != 0 {
		t.Fatalf("identical re-finds must not stamp: %+v", rows)
	}

	// Zero-stamp rows never appear: nothing was written for run 1.
	rows, err = db.ListDelta(ctx, 1, "", "", 100)
	if err != nil {
		t.Fatalf("ListDelta run 1: %v", err)
	}
	if len(rows) != 0 {
		t.Fatalf("pre-tracking rows leaked: %+v", rows)
	}
}

// TestDeltaLiveStamp pins the liveness rule: live_run_id stamps on the
// first empty-to-non-empty ips transition and never moves, so a host
// re-resolved in a later run does not report as newly live again.
func TestDeltaLiveStamp(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	now := time.Now()

	if err := db.UpsertSubdomain(ctx, "late.example.com", []string{"crt.sh"}, now, 1); err != nil {
		t.Fatalf("UpsertSubdomain: %v", err)
	}
	if err := db.SetSubdomainIPs(ctx, "late.example.com", []string{"192.0.2.1"}, 2); err != nil {
		t.Fatalf("SetSubdomainIPs: %v", err)
	}
	if err := db.SetSubdomainIPs(ctx, "late.example.com", []string{"192.0.2.1"}, 3); err != nil {
		t.Fatalf("SetSubdomainIPs again: %v", err)
	}

	rows, err := db.ListDelta(ctx, 3, "live", "", 10)
	if err != nil {
		t.Fatalf("ListDelta live run 3: %v", err)
	}
	if len(rows) != 0 {
		t.Fatalf("re-resolution must not re-stamp liveness: %+v", rows)
	}
	rows, err = db.ListDelta(ctx, 2, "live", "", 10)
	if err != nil {
		t.Fatalf("ListDelta live run 2: %v", err)
	}
	if len(rows) != 1 || rows[0].Key != "late.example.com" {
		t.Fatalf("first resolution must stamp live in run 2: %+v", rows)
	}
}

// TestDeltaKindFilter pins the filter-not-enum contract: kind narrows
// to one kind, an unknown kind returns empty rows without error, and
// the query filter stays a key substring.
func TestDeltaKindFilter(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	now := time.Now()

	if err := db.UpsertSubdomain(ctx, "api.example.com", []string{"crt.sh"}, now, 1); err != nil {
		t.Fatalf("UpsertSubdomain: %v", err)
	}
	if err := db.UpsertSecret(ctx, "jwt", "eyJhbGciOiJI", "https://example.com/a.js", "fixed", 1); err != nil {
		t.Fatalf("UpsertSecret: %v", err)
	}

	rows, err := db.ListDelta(ctx, 1, "subdomain", "", 10)
	if err != nil {
		t.Fatalf("ListDelta kind subdomain: %v", err)
	}
	if len(rows) != 1 || rows[0].Kind != "subdomain" {
		t.Fatalf("kind filter wrong: %+v", rows)
	}

	rows, err = db.ListDelta(ctx, 1, "nonsense", "", 10)
	if err != nil {
		t.Fatalf("ListDelta unknown kind must not error: %v", err)
	}
	if len(rows) != 0 {
		t.Fatalf("unknown kind must match nothing: %+v", rows)
	}

	rows, err = db.ListDelta(ctx, 1, "", "api", 10)
	if err != nil {
		t.Fatalf("ListDelta query: %v", err)
	}
	if len(rows) != 1 || rows[0].Key != "api.example.com" {
		t.Fatalf("query filter wrong: %+v", rows)
	}

	rows, err = db.ListDelta(ctx, 1, "", "a.js", 10)
	if err != nil {
		t.Fatalf("ListDelta secret query: %v", err)
	}
	if len(rows) != 1 || rows[0].Kind != "secret" {
		t.Fatalf("secret key is the bundle URL: %+v", rows)
	}
}
