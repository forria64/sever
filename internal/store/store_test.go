package store

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	_ "modernc.org/sqlite"
)

func openTestDB(t *testing.T) *DB {
	t.Helper()
	st, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	db, err := st.Open(context.Background(), "example.com")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

// TestReplaceHostTagsDropsStaleAndPreservesFirstRun pins the current-state
// rule for derived host tags: vanished tags are removed, while surviving
// tags keep their original first_run_id for delta reporting.
func TestReplaceHostTagsDropsStaleAndPreservesFirstRun(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	stale := HostTagRow{Hostname: "app.example.com", Tag: "upload", Source: "path"}
	kept := HostTagRow{Hostname: "app.example.com", Tag: "staging", Source: "hostname"}
	if err := db.UpsertHostTag(ctx, stale, 1); err != nil {
		t.Fatalf("UpsertHostTag stale: %v", err)
	}
	if err := db.UpsertHostTag(ctx, kept, 1); err != nil {
		t.Fatalf("UpsertHostTag kept: %v", err)
	}
	if err := db.ReplaceHostTags(ctx, []HostTagRow{kept}, 2); err != nil {
		t.Fatalf("ReplaceHostTags: %v", err)
	}
	rows, err := db.ListHostTags(ctx, "app.example.com", 10)
	if err != nil {
		t.Fatalf("ListHostTags: %v", err)
	}
	if len(rows) != 1 || rows[0] != kept {
		t.Fatalf("host tags = %+v, want only the current tag", rows)
	}
	delta, err := db.ListDelta(ctx, 2, "tag_new", "", 10)
	if err != nil {
		t.Fatalf("ListDelta: %v", err)
	}
	if len(delta) != 0 {
		t.Fatalf("surviving tag re-reported as new in run 2: %+v", delta)
	}
	firstRun, err := db.ListDelta(ctx, 1, "tag_new", "", 10)
	if err != nil {
		t.Fatalf("ListDelta run 1: %v", err)
	}
	if len(firstRun) != 1 || firstRun[0].Key != kept.Hostname ||
		firstRun[0].Detail != kept.Tag+" "+kept.Source {
		t.Fatalf("surviving tag lost its run-1 provenance: %+v", firstRun)
	}
}

// TestReplaceMailFindingsReplacesAcrossRuns pins the current-state rule:
// repeating a run's mail collection does not duplicate findings, and a
// later run's findings replace the earlier set wholesale.
func TestReplaceMailFindingsReplacesAcrossRuns(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	first := []MailFinding{
		{Severity: "medium", Protocol: "spf", Detail: "SPF ends with soft all; spoofing is possible"},
		{Severity: "high", Protocol: "verdict", Detail: "example.com is spoofable: no strict SPF"},
	}
	for runID := int64(1); runID <= 2; runID++ {
		if err := db.ReplaceMailFindings(ctx, first, runID); err != nil {
			t.Fatalf("ReplaceMailFindings: %v", err)
		}
	}
	rows, err := db.ListMailFindings(ctx, 100)
	if err != nil {
		t.Fatalf("ListMailFindings: %v", err)
	}
	if len(rows) != 2 {
		t.Fatalf("repeated replace produced %d rows, want 2", len(rows))
	}
	for _, row := range rows {
		if row.FirstRunID != 1 {
			t.Fatalf("surviving finding lost first-seen provenance: %+v", row)
		}
	}
	replacement := []MailFinding{
		{Severity: "medium", Protocol: "spf", Detail: "SPF ends with soft all; spoofing is possible"},
		{Severity: "high", Protocol: "spf", Detail: "no SPF record published; sender domain is unprotected"},
	}
	if err := db.ReplaceMailFindings(ctx, replacement, 3); err != nil {
		t.Fatalf("ReplaceMailFindings replacement: %v", err)
	}
	rows, err = db.ListMailFindings(ctx, 100)
	if err != nil {
		t.Fatalf("ListMailFindings: %v", err)
	}
	if len(rows) != 2 {
		t.Fatalf("stale findings survived replacement: %+v", rows)
	}
	for _, row := range rows {
		wantFirst := int64(3)
		if row.Detail == first[0].Detail {
			wantFirst = 1
		}
		if row.FirstRunID != wantFirst {
			t.Fatalf("finding %q first_run_id = %d, want %d", row.Detail, row.FirstRunID, wantFirst)
		}
	}
}

// TestReplaceMailRecordsReplacesAcrossRuns pins the current-state rule
// for the per-protocol record set: a clean collection's records replace
// the stored set wholesale, a stale absence row from an outage run is
// evicted by the clean run, MX provider rows ride the same replacement
// set, and the rdap rows the runner writes separately survive it.
func TestReplaceMailRecordsReplacesAcrossRuns(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	clean := []MailRecord{
		{Protocol: "tlsrpt", Key: "present", Value: "true"},
		{Protocol: "spf", Key: "policy", Value: "strict"},
		{Protocol: "mx", Key: "provider", Value: "example-mail"},
	}
	if err := db.ReplaceMailRecords(ctx, clean, 1); err != nil {
		t.Fatalf("ReplaceMailRecords clean: %v", err)
	}
	// An outage run recorded absence for a protocol it could not
	// observe (the live-target shape the runner's partial gate exists
	// for); the row lands beside the clean evidence.
	if err := db.SetMailRecord(ctx, "tlsrpt", "present", "false"); err != nil {
		t.Fatalf("SetMailRecord outage: %v", err)
	}
	rows, err := db.ListMailRecords(ctx, "", 100)
	if err != nil {
		t.Fatalf("ListMailRecords after outage: %v", err)
	}
	if len(rows) != 4 {
		t.Fatalf("outage row not stored: %+v", rows)
	}
	// The next clean collection replaces the whole set: the outage's
	// absence row is evicted, the surviving evidence stays.
	if err := db.ReplaceMailRecords(ctx, clean, 2); err != nil {
		t.Fatalf("ReplaceMailRecords replacement: %v", err)
	}
	rows, err = db.ListMailRecords(ctx, "", 100)
	if err != nil {
		t.Fatalf("ListMailRecords after replacement: %v", err)
	}
	if len(rows) != 3 {
		t.Fatalf("stale outage record survived replacement: %+v", rows)
	}
	for _, row := range rows {
		if row.Protocol == "tlsrpt" && row.Value == "false" {
			t.Fatalf("outage absence row survived: %+v", rows)
		}
		if row.FirstRunID != 1 {
			t.Fatalf("surviving record lost first-seen provenance: %+v", row)
		}
	}
	// The rdap rows the runner upserts separately must survive the
	// replacement: they are registrar metadata, not collection output.
	if err := db.SetMailRecord(ctx, "rdap", "registrar", "example registrar"); err != nil {
		t.Fatalf("SetMailRecord rdap: %v", err)
	}
	if err := db.ReplaceMailRecords(ctx, nil, 3); err != nil {
		t.Fatalf("ReplaceMailRecords empty: %v", err)
	}
	rows, err = db.ListMailRecords(ctx, "", 100)
	if err != nil {
		t.Fatalf("ListMailRecords after empty replace: %v", err)
	}
	if len(rows) != 1 || rows[0].Protocol != "rdap" {
		t.Fatalf("rdap rows must survive mail replacement: %+v", rows)
	}
}

func TestUpsertTechVersionDedupes(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()

	for i := 0; i < 3; i++ {
		if err := db.UpsertTechVersion(ctx, TechVersion{
			Product: "jquery", Version: "3.6.0",
			Source: "asset_url", SourceURL: "https://example.com/",
		}); err != nil {
			t.Fatalf("UpsertTechVersion: %v", err)
		}
	}
	rows, err := db.ListTechVersions(ctx, "", 100)
	if err != nil {
		t.Fatalf("ListTechVersions: %v", err)
	}
	if len(rows) != 1 {
		t.Fatalf("repeated evidence produced %d rows, want 1", len(rows))
	}

	if err := db.UpsertTechVersion(ctx, TechVersion{
		Product: "jquery", Version: "3.6.0",
		Source: "tech_regex", SourceURL: "https://example.com/",
	}); err != nil {
		t.Fatalf("UpsertTechVersion: %v", err)
	}
	rows, err = db.ListTechVersions(ctx, "", 100)
	if err != nil {
		t.Fatalf("ListTechVersions: %v", err)
	}
	if len(rows) != 2 {
		t.Fatalf("different sources must keep both rows: %d", len(rows))
	}
}

func TestListTechVersionsStableOrderAndFilter(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	seed := []TechVersion{
		{Product: "zebra", Version: "1.0", Source: "tech_regex", SourceURL: "https://z/"},
		{Product: "alpha", Version: "9.9", Source: "custom_field", SourceURL: "https://a/"},
		{Product: "alpha", Version: "1.0", Source: "tech_regex", SourceURL: "https://a2/"},
	}
	for _, record := range seed {
		if err := db.UpsertTechVersion(ctx, record); err != nil {
			t.Fatalf("UpsertTechVersion: %v", err)
		}
	}
	rows, err := db.ListTechVersions(ctx, "", 100)
	if err != nil {
		t.Fatalf("ListTechVersions: %v", err)
	}
	if len(rows) != 3 || rows[0].Product != "alpha" || rows[0].Version != "1.0" ||
		rows[1].Version != "9.9" || rows[2].Product != "zebra" {
		t.Fatalf("unstable order: %+v", rows)
	}
	filtered, err := db.ListTechVersions(ctx, "alpha", 100)
	if err != nil {
		t.Fatalf("ListTechVersions filtered: %v", err)
	}
	if len(filtered) != 2 || filtered[0].Product != "alpha" {
		t.Fatalf("product filter wrong: %+v", filtered)
	}
}

func TestRunLifecycle(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()

	runID, err := db.StartRun(ctx, time.Now())
	if err != nil {
		t.Fatalf("StartRun: %v", err)
	}
	run, err := db.RunByID(ctx, runID)
	if err != nil {
		t.Fatalf("RunByID: %v", err)
	}
	if run.State != RunStateRunning || run.Stage != "scout" {
		t.Fatalf("unexpected run: %+v", run)
	}

	if err := db.SetRunStage(ctx, runID, "surface", 3, 10); err != nil {
		t.Fatalf("SetRunStage: %v", err)
	}
	if err := db.CompleteRun(ctx, runID, time.Now()); err != nil {
		t.Fatalf("CompleteRun: %v", err)
	}
	run, err = db.RunByID(ctx, runID)
	if err != nil {
		t.Fatalf("RunByID: %v", err)
	}
	if run.State != RunStateCompleted || !run.FinishedAt.Valid {
		t.Fatalf("completion not recorded: %+v", run)
	}
	if run.Stage != "" || run.Done != 0 || run.Total != 0 {
		t.Fatalf("completed run must clear stage and counters: %+v", run)
	}
}

// TestSetRunStageOverwrites pins the counter wholesale-replace
// contract: a stage that repurposes the single pair mid-run (surface
// from crawl hosts to pulse urls) overwrites the previous stage's
// values entirely - no counter survives the write.
func TestSetRunStageOverwrites(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	runID, err := db.StartRun(ctx, time.Now())
	if err != nil {
		t.Fatalf("StartRun: %v", err)
	}
	if err := db.SetRunStage(ctx, runID, "surface", 3, 10); err != nil {
		t.Fatalf("SetRunStage: %v", err)
	}
	if err := db.SetRunStage(ctx, runID, "surface", 0, 5); err != nil {
		t.Fatalf("SetRunStage: %v", err)
	}
	run, err := db.RunByID(ctx, runID)
	if err != nil {
		t.Fatalf("RunByID: %v", err)
	}
	if run.Stage != "surface" || run.Done != 0 || run.Total != 5 {
		t.Fatalf("SetRunStage must overwrite the pair wholesale: %+v", run)
	}
}

func TestRestartRecoveryMarksInterrupted(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()

	runID, err := db.StartRun(ctx, time.Now())
	if err != nil {
		t.Fatalf("StartRun: %v", err)
	}
	running, err := db.RunningRuns(ctx)
	if err != nil {
		t.Fatalf("RunningRuns: %v", err)
	}
	if len(running) != 1 {
		t.Fatalf("expected 1 running run, got %d", len(running))
	}
	if err := db.MarkRunInterrupted(ctx, runID); err != nil {
		t.Fatalf("MarkRunInterrupted: %v", err)
	}
	running, err = db.RunningRuns(ctx)
	if err != nil {
		t.Fatalf("RunningRuns: %v", err)
	}
	if len(running) != 0 {
		t.Fatalf("expected 0 running runs after recovery, got %d", len(running))
	}
}

func TestSubdomainSourceAccumulation(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()

	if err := db.UpsertSubdomain(ctx, "a.example.com", []string{"crt.sh"}, time.Now(), 1); err != nil {
		t.Fatalf("UpsertSubdomain: %v", err)
	}
	if err := db.UpsertSubdomain(ctx, "a.example.com", []string{"otx", "crt.sh"}, time.Now(), 1); err != nil {
		t.Fatalf("UpsertSubdomain: %v", err)
	}
	rows, err := db.ListSubdomains(ctx, "", 100)
	if err != nil {
		t.Fatalf("ListSubdomains: %v", err)
	}
	if len(rows) != 1 {
		t.Fatalf("expected 1 row, got %d", len(rows))
	}
	if got := strings.Join(rows[0].Sources, ","); got != "crt.sh,otx" {
		t.Fatalf("sources not deduped: %q", got)
	}
	if err := db.SetSubdomainIPs(ctx, "a.example.com", []string{"192.0.2.1"}, 1); err != nil {
		t.Fatalf("SetSubdomainIPs: %v", err)
	}
	if err := db.SetSubdomainGate(ctx, "a.example.com", "customer", "direct-a"); err != nil {
		t.Fatalf("SetSubdomainGate: %v", err)
	}
	// The view query is a substring filter over hostname/gate_class.
	rows, _ = db.ListSubdomains(ctx, "a.example", 10)
	if len(rows) != 1 {
		t.Fatalf("gate filter failed: %d", len(rows))
	}
	rows, _ = db.ListSubdomains(ctx, "nomatch", 10)
	if len(rows) != 0 {
		t.Fatalf("gate filter matched wrong class: %d", len(rows))
	}
	unresolved, err := db.UnresolvedHostnames(ctx, 10)
	if err != nil {
		t.Fatalf("UnresolvedHostnames: %v", err)
	}
	if len(unresolved) != 0 {
		t.Fatalf("resolved host leaked into unresolved: %v", unresolved)
	}
	if err := db.UpsertSubdomain(ctx, "b.example.com", []string{"anubis"}, time.Now(), 1); err != nil {
		t.Fatalf("UpsertSubdomain: %v", err)
	}
	unresolved, _ = db.UnresolvedHostnames(ctx, 10)
	if len(unresolved) != 1 || unresolved[0] != "b.example.com" {
		t.Fatalf("unresolved detection wrong: %v", unresolved)
	}
}

// TestDormantMarking pins the live-target dead-host case: a typed
// NXDOMAIN crawl error marks the subdomain dormant, the marker is
// idempotent, and DormantHostnames lists it for crawl resumption skip.
func TestDormantMarking(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()

	if err := db.UpsertSubdomain(ctx, "hu.example.com", []string{"crt.sh"}, time.Now(), 1); err != nil {
		t.Fatalf("UpsertSubdomain: %v", err)
	}
	if err := db.SetSubdomainGate(ctx, "hu.example.com", "customer", "direct-a"); err != nil {
		t.Fatalf("SetSubdomainGate: %v", err)
	}
	if err := db.MarkSubdomainDormant(ctx, "hu.example.com"); err != nil {
		t.Fatalf("MarkSubdomainDormant: %v", err)
	}
	if err := db.MarkSubdomainDormant(ctx, "hu.example.com"); err != nil {
		t.Fatalf("MarkSubdomainDormant second: %v", err)
	}
	dormant, err := db.DormantHostnames(ctx, 10)
	if err != nil {
		t.Fatalf("DormantHostnames: %v", err)
	}
	if !dormant["hu.example.com"] {
		t.Fatalf("hu.example.com not dormant: %v", dormant)
	}
	if len(dormant) != 1 {
		t.Fatalf("dormant list wrong: %v", dormant)
	}
	rows, err := db.ListSubdomains(ctx, "", 10)
	if err != nil {
		t.Fatalf("ListSubdomains: %v", err)
	}
	if rows[0].GateClass != "customer" {
		t.Fatalf("dormant marker must not touch class: %+v", rows[0])
	}
	if !strings.Contains(rows[0].GateSignal, "dormant") ||
		strings.Count(rows[0].GateSignal, "dormant") != 1 {
		t.Fatalf("signal marker wrong: %q", rows[0].GateSignal)
	}
	if err := db.MarkSubdomainDormant(ctx, "missing.example.com"); err != nil {
		t.Fatalf("marking unknown host must be a no-op: %v", err)
	}
}

// TestPackRoundTrip pins the escape round trip for every ambiguous
// sequence: a lone pipe, a lone backslash, the literal \p pair, and
// the backslash-then-pipe mix whose old encoding corrupted silently.
func TestPackRoundTrip(t *testing.T) {
	tests := []struct {
		name   string
		values []string
	}{
		{"pipe", []string{"has|pipe", "plain"}},
		{"backslash", []string{`has\slash`, "plain"}},
		{"literal escape pair", []string{`has\pmark`}},
		{"backslash before pipe", []string{`tail\`, "has|pipe"}},
		{"all three", []string{`a\`, `b|c`, `d\pe`}},
		{"windows-ish path", []string{`C:\Users\test`}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			packed := joinPack(test.values)
			got := splitPack(packed)
			if len(got) != len(test.values) {
				t.Fatalf("pack %q -> %v: count mismatch", packed, got)
			}
			for i := range test.values {
				if got[i] != test.values[i] {
					t.Fatalf("pack round trip broken: %q -> %v", packed, got)
				}
			}
		})
	}
	if splitPack("") != nil {
		t.Fatal("empty pack must split to nil")
	}
}

// TestSanitizeDomainRejectsUnsafe pins the filename-safety contract:
// the check set mirrors jobs.NormalizeDomain, so #, %, spaces, and
// control characters fail loudly instead of reaching a path.
func TestSanitizeDomainRejectsUnsafe(t *testing.T) {
	tests := []struct {
		name    string
		domain  string
		wantErr bool
	}{
		{"clean domain", "example.com", false},
		{"uppercase folds", "EXAMPLE.com", false},
		{"hash rejected", "ex#ample.com", true},
		{"percent rejected", "ex%ample.com", true},
		{"space rejected", "ex ample.com", true},
		{"slash rejected", "ex/ample.com", true},
		{"control char rejected", "ex\tample.com", true},
		{"replacement rune rejected", "ex\ufffdample.com", true},
		{"traversal rejected", "example..com", true},
		{"empty rejected", "", true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cleaned, err := sanitizeDomain(test.domain)
			if (err != nil) != test.wantErr {
				t.Fatalf("sanitizeDomain(%q) err = %v, wantErr %v", test.domain, err, test.wantErr)
			}
			if err == nil && cleaned != strings.ToLower(strings.TrimSuffix(test.domain, ".")) {
				t.Fatalf("cleaned = %q, want lowercased trimmed input", cleaned)
			}
		})
	}
}

func TestDNSUpsertDedupes(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	if err := db.UpsertDNS(ctx, "example.com", "A", "192.0.2.1", 300); err != nil {
		t.Fatalf("UpsertDNS: %v", err)
	}
	if err := db.UpsertDNS(ctx, "example.com", "A", "192.0.2.1", 300); err != nil {
		t.Fatalf("UpsertDNS second: %v", err)
	}
	records, err := db.ListDNS(ctx, "A", 10)
	if err != nil {
		t.Fatalf("ListDNS: %v", err)
	}
	if len(records) != 1 {
		t.Fatalf("dns dedupe failed: %d records", len(records))
	}
	records, _ = db.ListDNS(ctx, "AAAA", 10)
	if len(records) != 0 {
		t.Fatal("rtype filter failed")
	}
}

func TestRenderedPageOverwriteKeepsFlag(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()

	page := Page{
		Hostname:   "example.com",
		URL:        "https://example.com/",
		StatusCode: 200,
		Title:      "static",
		BodyHash:   "static-hash",
	}
	if err := db.UpsertPage(ctx, page, 1); err != nil {
		t.Fatalf("UpsertPage static: %v", err)
	}
	pages, err := db.ListPages(ctx, "example.com", 10)
	if err != nil || len(pages) != 1 || pages[0].Rendered {
		t.Fatalf("static row must read rendered=false: %v %+v", err, pages)
	}

	rendered := page
	rendered.Title = "rendered"
	rendered.BodyHash = "rendered-hash"
	rendered.Rendered = true
	if err := db.UpsertPage(ctx, rendered, 2); err != nil {
		t.Fatalf("UpsertPage rendered: %v", err)
	}
	pages, err = db.ListPages(ctx, "example.com", 10)
	if err != nil || len(pages) != 1 {
		t.Fatalf("ListPages after render: %v %+v", err, pages)
	}
	if !pages[0].Rendered || pages[0].Title != "rendered" {
		t.Fatalf("rendered overwrite lost: %+v", pages[0])
	}
}

func TestPagesAndPulse(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()

	page := Page{
		Hostname:    "example.com",
		URL:         "https://example.com/",
		StatusCode:  200,
		Title:       "home",
		ContentType: "text/html",
		Tech:        []string{"nextjs"},
		BodyHash:    "abc123",
	}
	if err := db.UpsertPage(ctx, page, 1); err != nil {
		t.Fatalf("UpsertPage: %v", err)
	}
	page.Tech = append(page.Tech, "jquery")
	if err := db.UpsertPage(ctx, page, 1); err != nil {
		t.Fatalf("UpsertPage overwrite: %v", err)
	}
	pages, err := db.ListPages(ctx, "example.com", 10)
	if err != nil {
		t.Fatalf("ListPages: %v", err)
	}
	if len(pages) != 1 || len(pages[0].Tech) != 2 {
		t.Fatalf("page upsert wrong: %+v", pages)
	}

	now := time.Now()
	if err := db.UpsertPulseResult(ctx, PulseResult{
		URL:            "https://example.com/old",
		Classification: "dead",
		StatusCode:     404,
	}, now, 1); err != nil {
		t.Fatalf("UpsertPulseResult: %v", err)
	}
	results, err := db.ListPulseResults(ctx, "example.com", 10)
	if err != nil {
		t.Fatalf("ListPulseResults: %v", err)
	}
	if len(results) != 1 || results[0].Classification != "dead" {
		t.Fatalf("pulse rows wrong: %+v", results)
	}
}

// TestPulseProvenanceStamps pins the run provenance contract: insert
// stamps checked_run_id and first_checked_run_id together, the update
// branch moves checked_run_id while first_checked_run_id survives, and
// previous_classification carries the pre-overwrite value only after
// an overwrite.
func TestPulseProvenanceStamps(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	now := time.Now()

	if err := db.UpsertPulseResult(ctx, PulseResult{
		URL: "https://example.com/a", Classification: "alive",
	}, now, 7); err != nil {
		t.Fatalf("first upsert: %v", err)
	}
	if err := db.UpsertPulseResult(ctx, PulseResult{
		URL: "https://example.com/a", Classification: "dead",
	}, now, 9); err != nil {
		t.Fatalf("second upsert: %v", err)
	}
	var checked, firstChecked int64
	var previous string
	if err := db.db.QueryRowContext(ctx,
		`SELECT checked_run_id, first_checked_run_id, previous_classification
		 FROM pulse_results WHERE url = ?`, "https://example.com/a").
		Scan(&checked, &firstChecked, &previous); err != nil {
		t.Fatal(err)
	}
	if checked != 9 || firstChecked != 7 || previous != "alive" {
		t.Fatalf("provenance wrong: checked=%d first=%d previous=%q",
			checked, firstChecked, previous)
	}
	// An unchanged re-upsert leaves previous_classification set (it
	// still names the prior value; the delta kinds filter by mismatch).
	if err := db.UpsertPulseResult(ctx, PulseResult{
		URL: "https://example.com/a", Classification: "dead",
	}, now, 11); err != nil {
		t.Fatalf("third upsert: %v", err)
	}
	if err := db.db.QueryRowContext(ctx,
		`SELECT checked_run_id, previous_classification
		 FROM pulse_results WHERE url = ?`, "https://example.com/a").
		Scan(&checked, &previous); err != nil {
		t.Fatal(err)
	}
	if checked != 11 || previous != "dead" {
		t.Fatalf("unchanged upsert wrong: checked=%d previous=%q", checked, previous)
	}
}

// TestHostPageErrorState pins the resurrection-evidence reader: the
// host's page rows counted against errored ones, zero rows read as
// total 0, and other hosts' rows do not leak in.
func TestHostPageErrorState(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	base := Page{Hostname: "hu.example.com", URL: "https://hu.example.com/"}
	if err := db.UpsertPage(ctx, base, 1); err != nil {
		t.Fatal(err)
	}
	broken := base
	broken.URL = "https://hu.example.com/x"
	broken.Error = "fetching https://hu.example.com/x: dial tcp: no such host"
	if err := db.UpsertPage(ctx, broken, 1); err != nil {
		t.Fatal(err)
	}
	other := Page{Hostname: "ok.example.com", URL: "https://ok.example.com/"}
	if err := db.UpsertPage(ctx, other, 1); err != nil {
		t.Fatal(err)
	}

	errored, total, err := db.HostPageErrorState(ctx, "hu.example.com")
	if err != nil {
		t.Fatalf("HostPageErrorState: %v", err)
	}
	if total != 2 || errored != 1 {
		t.Fatalf("mixed host: errored=%d total=%d, want 1/2", errored, total)
	}
	errored, total, err = db.HostPageErrorState(ctx, "ok.example.com")
	if err != nil {
		t.Fatalf("HostPageErrorState: %v", err)
	}
	if total != 1 || errored != 0 {
		t.Fatalf("healthy host: errored=%d total=%d, want 0/1", errored, total)
	}
	errored, total, err = db.HostPageErrorState(ctx, "absent.example.com")
	if err != nil {
		t.Fatalf("HostPageErrorState: %v", err)
	}
	if total != 0 || errored != 0 {
		t.Fatalf("absent host: errored=%d total=%d, want 0/0", errored, total)
	}
}

// TestCrawlHealthUpsertIdempotentAndFiltered pins the per-IP crawl
// health row: rewrites under the same (run_id, ip) key replace, the
// query filter narrows by IP substring, and another run's rows never
// leak in.
func TestCrawlHealthUpsertIdempotentAndFiltered(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	row := CrawlHealth{
		RunID: 1, IP: "192.0.2.10", HostsTotal: 4, HostsFailed: 2,
		HostsRecovered: 1, FetchTimeouts: 5, ParkEvents: 1,
		CooldownRetries: 1, Outcome: CrawlOutcomeTarpitted,
	}
	if err := db.UpsertCrawlHealth(ctx, row); err != nil {
		t.Fatalf("UpsertCrawlHealth: %v", err)
	}
	updated := row
	updated.HostsRecovered = 2
	updated.Outcome = CrawlOutcomeOK
	if err := db.UpsertCrawlHealth(ctx, updated); err != nil {
		t.Fatalf("UpsertCrawlHealth again: %v", err)
	}
	other := CrawlHealth{RunID: 2, IP: "192.0.2.10", HostsTotal: 1, Outcome: CrawlOutcomeOK}
	if err := db.UpsertCrawlHealth(ctx, other); err != nil {
		t.Fatalf("UpsertCrawlHealth other run: %v", err)
	}

	rows, err := db.ListCrawlHealth(ctx, 1, "", 10)
	if err != nil {
		t.Fatalf("ListCrawlHealth: %v", err)
	}
	if len(rows) != 1 || rows[0].HostsRecovered != 2 || rows[0].Outcome != CrawlOutcomeOK {
		t.Fatalf("rewritten row wrong: %+v", rows)
	}
	rows, err = db.ListCrawlHealth(ctx, 1, "192.0.2.1", 10)
	if err != nil {
		t.Fatalf("ListCrawlHealth filtered: %v", err)
	}
	if len(rows) != 1 {
		t.Fatalf("substring filter wrong: %+v", rows)
	}
	rows, err = db.ListCrawlHealth(ctx, 1, "no-match", 10)
	if err != nil {
		t.Fatalf("ListCrawlHealth no-match: %v", err)
	}
	if len(rows) != 0 {
		t.Fatalf("no-match filter returned rows: %+v", rows)
	}
}

// TestDeltaPulseKinds pins the two pulse delta kinds: first classification
// is pulse_new, a changed classification is pulse_changed, and an
// unchanged re-check produces neither.
func TestDeltaPulseKinds(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	now := time.Now()

	if err := db.UpsertPulseResult(ctx, PulseResult{
		URL: "https://example.com/n", Classification: "alive",
	}, now, 1); err != nil {
		t.Fatal(err)
	}
	if err := db.UpsertPulseResult(ctx, PulseResult{
		URL: "https://example.com/c", Classification: "alive",
	}, now, 1); err != nil {
		t.Fatal(err)
	}
	rows, err := db.ListDelta(ctx, 1, "pulse_new", "", 10)
	if err != nil {
		t.Fatalf("ListDelta pulse_new: %v", err)
	}
	if len(rows) != 2 {
		t.Fatalf("pulse_new rows = %d, want 2: %+v", len(rows), rows)
	}
	if rows, err = db.ListDelta(ctx, 1, "pulse_changed", "", 10); err != nil {
		t.Fatal(err)
	}
	if len(rows) != 0 {
		t.Fatalf("no change yet, pulse_changed rows = %d: %+v", len(rows), rows)
	}

	if err := db.UpsertPulseResult(ctx, PulseResult{
		URL: "https://example.com/c", Classification: "dead",
	}, now, 2); err != nil {
		t.Fatal(err)
	}
	if err := db.UpsertPulseResult(ctx, PulseResult{
		URL: "https://example.com/n", Classification: "alive",
	}, now, 2); err != nil {
		t.Fatal(err)
	}
	rows, err = db.ListDelta(ctx, 2, "pulse_changed", "", 10)
	if err != nil {
		t.Fatalf("ListDelta pulse_changed: %v", err)
	}
	if len(rows) != 1 || rows[0].Key != "https://example.com/c" ||
		rows[0].Detail != "dead" {
		t.Fatalf("pulse_changed wrong: %+v", rows)
	}
	rows, err = db.ListDelta(ctx, 2, "pulse_new", "", 10)
	if err != nil {
		t.Fatalf("ListDelta pulse_new run2: %v", err)
	}
	if len(rows) != 0 {
		t.Fatalf("no new URLs at run 2, rows = %d: %+v", len(rows), rows)
	}
}

func TestCVEMemoRoundTrip(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()

	_, err := db.GetCVEMemo(ctx, "nginx", "k=nginx", time.Hour)
	if err == nil {
		t.Fatal("memo miss must error")
	}
	if err := db.PutCVEMemo(ctx, "nginx", "k=nginx", `[{"id":"CVE-1"}]`, time.Now()); err != nil {
		t.Fatalf("PutCVEMemo: %v", err)
	}
	result, err := db.GetCVEMemo(ctx, "nginx", "k=nginx", time.Hour)
	if err != nil {
		t.Fatalf("GetCVEMemo: %v", err)
	}
	if result != `[{"id":"CVE-1"}]` {
		t.Fatalf("memo value wrong: %q", result)
	}
	// An entry older than the TTL reads as a miss: expired entries
	// re-query instead of pinning stale results. The fixture writes a
	// genuinely stale timestamp directly - a fresh put is younger than
	// any positive TTL by construction.
	stale := time.Now().Add(-24 * time.Hour)
	if err := db.PutCVEMemo(ctx, "nginx", "k=nginx", `[{"id":"CVE-2"}]`, stale); err != nil {
		t.Fatalf("PutCVEMemo stale: %v", err)
	}
	if _, err := db.GetCVEMemo(ctx, "nginx", "k=nginx", time.Hour); err == nil {
		t.Fatal("expired memo must read as a miss")
	}
}

func TestLogEventsFilterAndTail(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()

	runID, err := db.StartRun(ctx, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	base := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	serverRows := []struct {
		stage, level, host, event, detail string
		at                                time.Time
	}{
		{"scout", "info", "api.example.com", "scope accepted", "plain text", base},
		{"surface", "warn", "shop.example.com", "crawl failed", "100% timeout", base.Add(time.Minute)},
		{"surface", "error", "api.example.com", "crawl failed", "context deadline", base.Add(2 * time.Minute)},
		{"enum", "info", "admin.example.com", "enum done", "5 paths", base.Add(3 * time.Minute)},
	}
	for _, row := range serverRows {
		if err := db.AddLogEvent(ctx, runID, row.at, row.stage, row.level,
			row.host, row.event, row.detail); err != nil {
			t.Fatalf("AddLogEvent: %v", err)
		}
	}
	refs := []LogRef{{Kind: "url", Value: "https://api.example.com/"}}
	agentID, err := db.AddAgentLogEvent(ctx, base.Add(4*time.Minute), AgentLogAppend{
		Phase: LogPhaseTest, Target: "api.example.com", Event: "probed id",
		Observed: "500 error", Scope: LogScopeInScope, Refs: refs,
	})
	if err != nil {
		t.Fatalf("AddAgentLogEvent: %v", err)
	}

	events, hasMore, err := db.ListLogEvents(ctx, LogFilter{Limit: 10})
	if err != nil {
		t.Fatalf("ListLogEvents: %v", err)
	}
	if len(events) != 5 || hasMore {
		t.Fatalf("events = %d hasMore = %v, want 5 and false", len(events), hasMore)
	}
	if events[0].ID != agentID || events[0].Source != LogSourceAgent ||
		events[0].Phase != LogPhaseTest || events[0].Scope != LogScopeInScope ||
		len(events[0].Refs) != 1 || events[0].Refs[0] != refs[0] {
		t.Fatalf("newest event = %+v, want the agent row", events[0])
	}
	if events[0].RunID != 0 || events[len(events)-1].Source != LogSourceServer {
		t.Fatalf("run or source provenance wrong: first=%+v last=%+v",
			events[0], events[len(events)-1])
	}
	for i := 1; i < len(events); i++ {
		if events[i].ID >= events[i-1].ID {
			t.Fatalf("events not recent-first: %+v", events)
		}
	}

	cases := []struct {
		name   string
		filter LogFilter
		want   int
	}{
		{"server run pointer keeps agent rows", LogFilter{ServerRunID: &runID, Limit: 10}, 5},
		{"source server", LogFilter{Source: LogSourceServer, Limit: 10}, 4},
		{"source agent", LogFilter{Source: LogSourceAgent, Limit: 10}, 1},
		{"phase", LogFilter{Phase: LogPhaseTest, Limit: 10}, 1},
		{"stage", LogFilter{Stage: "surface", Limit: 10}, 2},
		{"level", LogFilter{Level: "warn", Limit: 10}, 1},
		{"scope", LogFilter{Scope: LogScopeInScope, Limit: 10}, 1},
		{"target", LogFilter{Target: "api.example.com", Limit: 10}, 3},
		{"query escapes percent", LogFilter{Query: "%", Limit: 10}, 1},
		{"since and until", LogFilter{
			Since: base.Add(2 * time.Minute), Until: base.Add(3 * time.Minute), Limit: 10,
		}, 2},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			got, _, err := db.ListLogEvents(ctx, test.filter)
			if err != nil {
				t.Fatalf("ListLogEvents: %v", err)
			}
			if len(got) != test.want {
				t.Fatalf("got %d events, want %d: %+v", len(got), test.want, got)
			}
		})
	}

	page, more, err := db.ListLogEvents(ctx, LogFilter{Limit: 2})
	if err != nil || len(page) != 2 || !more {
		t.Fatalf("first page = %+v more=%v err=%v", page, more, err)
	}
	next, more, err := db.ListLogEvents(ctx, LogFilter{Cursor: page[len(page)-1].ID, Limit: 2})
	if err != nil || len(next) != 2 || !more {
		t.Fatalf("second page = %+v more=%v err=%v", next, more, err)
	}
	if next[0].ID >= page[len(page)-1].ID {
		t.Fatalf("cursor did not narrow: %+v", next)
	}
	for _, limit := range []int{0, -1} {
		if _, _, err := db.ListLogEvents(ctx, LogFilter{Limit: limit}); err == nil {
			t.Fatalf("ListLogEvents with limit %d must fail", limit)
		}
	}
}

func TestTrimRunsAndLogRetention(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()

	runIDs := make([]int64, 0, 3)
	for i := 0; i < 3; i++ {
		runID, err := db.StartRun(ctx, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		runIDs = append(runIDs, runID)
		if err := db.AddLogEvent(ctx, runID, time.Now(), "scout", "info", "", "e", ""); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.TrimRuns(ctx, 2); err != nil {
		t.Fatalf("TrimRuns: %v", err)
	}
	runs, err := db.ListRuns(ctx, 10)
	if err != nil {
		t.Fatalf("ListRuns: %v", err)
	}
	if len(runs) != 2 {
		t.Fatalf("expected 2 runs after trim, got %d", len(runs))
	}
	old := runIDs[0]
	oldEvents, _, err := db.ListLogEvents(ctx, LogFilter{ServerRunID: &old, Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(oldEvents) != 1 {
		t.Fatalf("trimmed run lost its log rows: %+v", oldEvents)
	}
	for _, run := range runs {
		events, _, err := db.ListLogEvents(ctx, LogFilter{ServerRunID: &run.ID, Limit: 100})
		if err != nil {
			t.Fatal(err)
		}
		if len(events) != 1 {
			t.Fatalf("orphan logs for run %d", run.ID)
		}
	}
}

func TestSanitizeDomain(t *testing.T) {
	if _, err := sanitizeDomain("../evil"); err == nil {
		t.Fatal("path traversal must fail")
	}
	if _, err := sanitizeDomain(""); err == nil {
		t.Fatal("empty domain must fail")
	}
	if got, err := sanitizeDomain("Example.COM."); err != nil || got != "example.com" {
		t.Fatalf("normalization wrong: %q %v", got, err)
	}
}

func TestStoreDeleteAndList(t *testing.T) {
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

	if _, err := os.Stat(filepath.Join(dir, "example.com", "target.db")); err != nil {
		t.Fatalf("target.db missing: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "example.com", "blobs")); err != nil {
		t.Fatalf("blobs dir missing: %v", err)
	}

	domains, err := st.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(domains) != 1 || domains[0] != "example.com" {
		t.Fatalf("list wrong: %v", domains)
	}
	if err := st.Delete("example.com"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "example.com")); !os.IsNotExist(err) {
		t.Fatalf("domain dir survived delete: %v", err)
	}
	domains, _ = st.List()
	if len(domains) != 0 {
		t.Fatalf("delete left files: %v", domains)
	}
}

// TestListEndpointsEscapesLIKE pins the literal-match contract for the
// endpoints query: both LIKE wildcards must match literally, so a
// filter naming `_` matches only the underscore-bearing row and never
// the letter-for-letter row a wildcard would also hit.
func TestListEndpointsEscapesLIKE(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	if err := db.UpsertEndpoint(ctx, "/api/v1_users", "https://example.com/b.js", true, 1); err != nil {
		t.Fatalf("UpsertEndpoint: %v", err)
	}
	if err := db.UpsertEndpoint(ctx, "/api/v1Xusers", "https://example.com/b.js", true, 1); err != nil {
		t.Fatalf("UpsertEndpoint: %v", err)
	}
	if err := db.UpsertEndpoint(ctx, "/api/v10/users", "https://example.com/b.js", true, 1); err != nil {
		t.Fatalf("UpsertEndpoint: %v", err)
	}

	rows, err := db.ListEndpoints(ctx, "v1_users", 10)
	if err != nil {
		t.Fatalf("ListEndpoints: %v", err)
	}
	// Unescaped, "v1_users" would match v1Xusers (underscore wildcard)
	// and v10/users would leak through a percent wildcard anywhere.
	if len(rows) != 1 || rows[0].Endpoint != "/api/v1_users" {
		t.Fatalf("underscore must match literally, got %+v", rows)
	}

	rows, err = db.ListEndpoints(ctx, "10/users", 10)
	if err != nil {
		t.Fatalf("ListEndpoints: %v", err)
	}
	if len(rows) != 1 || rows[0].Endpoint != "/api/v10/users" {
		t.Fatalf("slash-filter must match exactly one row, got %+v", rows)
	}

	// A bare wildcard filter matches nothing: % and _ are literals.
	rows, err = db.ListEndpoints(ctx, "%", 10)
	if err != nil {
		t.Fatalf("ListEndpoints: %v", err)
	}
	if len(rows) != 0 {
		t.Fatalf("bare percent must match nothing, got %+v", rows)
	}
}

func TestSchemaVersionDowngradeFails(t *testing.T) {
	dir := t.TempDir()
	st, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	db, err := st.Open(context.Background(), "example.com")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.db.Exec(`UPDATE schema_version SET version = 999`); err != nil {
		t.Fatal(err)
	}
	// Reopen the same file through a fresh store handle: the newer
	// schema must fail loudly instead of half-working.
	st2, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	reopened, err := st2.Open(context.Background(), "example.com")
	if err == nil {
		_ = reopened.Close()
		t.Fatal("newer schema must fail to open")
	}
	if !strings.Contains(err.Error(), "newer") {
		t.Fatalf("wrong error: %v", err)
	}
}

// TestMigrationFromVersion1Shapes pins the v1-to-v2 upgrade path: a
// database stamped version 1 with pre-stamp rows reopens cleanly, the
// post-release columns exist with their declared types, and the
// pre-upgrade rows carry stamp 0 so they never appear in the delta.
func TestMigrationFromVersion1Shapes(t *testing.T) {
	dir := t.TempDir()
	// Shape a v1 database by hand: current tables minus the post-release
	// columns, stamped version 1, carrying one subdomain row written
	// before stamping existed.
	dbPath := filepath.Join(dir, "example.com.db")
	bootstrap, err := sql.Open("sqlite", "file:"+dbPath)
	if err != nil {
		t.Fatal(err)
	}
	v1Schema := `
CREATE TABLE schema_version (version INTEGER NOT NULL);
INSERT INTO schema_version (version) VALUES (1);
CREATE TABLE subdomains (
	hostname TEXT PRIMARY KEY,
	sources TEXT NOT NULL DEFAULT '',
	gate_class TEXT NOT NULL DEFAULT '',
	gate_signal TEXT NOT NULL DEFAULT '',
	ips TEXT NOT NULL DEFAULT '',
	dormant INTEGER NOT NULL DEFAULT 0
);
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
	error TEXT NOT NULL DEFAULT ''
);
INSERT INTO subdomains (hostname) VALUES ('legacy.example.com');
INSERT INTO pages (hostname, url) VALUES ('legacy.example.com', 'https://legacy.example.com/');
`
	if _, err := bootstrap.Exec(v1Schema); err != nil {
		t.Fatalf("shaping v1 database: %v", err)
	}
	if err := bootstrap.Close(); err != nil {
		t.Fatal(err)
	}

	st, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	db, err := st.Open(context.Background(), "example.com")
	if err != nil {
		t.Fatalf("migrating v1 database: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()

	// The post-release columns exist with the embedded schema's
	// declared types: INTEGER stamps and TEXT previous_classification.
	var gotType string
	if err := db.db.QueryRow(
		`SELECT type FROM pragma_table_info('pulse_results') WHERE name = 'previous_classification'`,
	).Scan(&gotType); err != nil {
		t.Fatalf("previous_classification missing after migration: %v", err)
	}
	if gotType != "TEXT" {
		t.Fatalf("previous_classification type %q, want TEXT", gotType)
	}
	if err := db.db.QueryRow(
		`SELECT type FROM pragma_table_info('pages') WHERE name = 'first_run_id'`,
	).Scan(&gotType); err != nil {
		t.Fatalf("pages.first_run_id missing after migration: %v", err)
	}
	if gotType != "INTEGER" {
		t.Fatalf("pages.first_run_id type %q, want INTEGER", gotType)
	}
	if err := db.db.QueryRow(
		`SELECT type FROM pragma_table_info('pages') WHERE name = 'rendered'`,
	).Scan(&gotType); err != nil {
		t.Fatalf("pages.rendered missing after migration: %v", err)
	}
	if gotType != "INTEGER" {
		t.Fatalf("pages.rendered type %q, want INTEGER", gotType)
	}

	// The migrated rows never enter the delta: their stamps stayed 0.
	runID, err := db.StartRun(ctx, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	rows, err := db.ListDelta(ctx, runID, "", "", 100)
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range rows {
		if row.Key == "legacy.example.com" || row.Key == "https://legacy.example.com/" {
			t.Fatalf("pre-upgrade row leaked into delta: %+v", row)
		}
	}
}

func TestSourceHealthUpsertAndList(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()

	if err := db.UpsertSourceHealth(ctx, SourceHealth{
		RunID: 1, Kind: "enum", Source: "crt.sh", Reported: 12, Status: SourceStatusOK,
	}); err != nil {
		t.Fatalf("UpsertSourceHealth: %v", err)
	}
	if err := db.UpsertSourceHealth(ctx, SourceHealth{
		RunID: 1, Kind: "enum", Source: "otx", Status: SourceStatusEmpty,
	}); err != nil {
		t.Fatalf("UpsertSourceHealth: %v", err)
	}
	if err := db.UpsertSourceHealth(ctx, SourceHealth{
		RunID: 1, Kind: "enum", Source: "anubis", Reported: 3,
		Status: SourceStatusError, Error: "timeout",
	}); err != nil {
		t.Fatalf("UpsertSourceHealth: %v", err)
	}
	if err := db.UpsertSourceHealth(ctx, SourceHealth{
		RunID: 1, Kind: "archive", Source: "otx", Reported: 40, Status: SourceStatusOK,
	}); err != nil {
		t.Fatalf("UpsertSourceHealth archive kind: %v", err)
	}
	// Idempotent rewrite: the resumed run replaces its own rows.
	if err := db.UpsertSourceHealth(ctx, SourceHealth{
		RunID: 1, Kind: "enum", Source: "crt.sh", Reported: 15, Status: SourceStatusOK,
	}); err != nil {
		t.Fatalf("UpsertSourceHealth rewrite: %v", err)
	}

	rows, err := db.ListSourceHealth(ctx, 1, "", 100)
	if err != nil {
		t.Fatalf("ListSourceHealth: %v", err)
	}
	if len(rows) != 4 {
		t.Fatalf("expected 4 rows, got %d: %+v", len(rows), rows)
	}
	if rows[0].Kind != "archive" {
		t.Fatalf("kind ordering wrong: %+v", rows[0])
	}
	for _, row := range rows {
		if row.Source == "crt.sh" && row.Reported != 15 {
			t.Fatalf("rewrite did not replace reported: %+v", row)
		}
	}
	filtered, err := db.ListSourceHealth(ctx, 1, "anubis", 100)
	if err != nil {
		t.Fatalf("ListSourceHealth query: %v", err)
	}
	if len(filtered) != 1 || filtered[0].Status != SourceStatusError {
		t.Fatalf("filtered rows wrong: %+v", filtered)
	}
	other, _ := db.ListSourceHealth(ctx, 2, "", 100)
	if len(other) != 0 {
		t.Fatalf("run isolation broken: %+v", other)
	}
	if count, err := db.CountSourceHealth(ctx, 1); err != nil || count != 4 {
		t.Fatalf("CountSourceHealth = %d, %v", count, err)
	}
}

func TestCatchAllUpsertAndList(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()

	if err := db.UpsertCatchAll(ctx, CatchAll{
		RunID: 1, Zone: "example.com", HasBaseline: true,
		Status: 404, Length: 1204, Words: 45, Lines: 12, NormLength: 1180,
		ProbesTotal: 6, ProbesWall: 1, ProbesMatch: 5,
		MatchedHosts: 3, Representative: "app.example.com",
	}); err != nil {
		t.Fatalf("UpsertCatchAll: %v", err)
	}
	if err := db.UpsertCatchAll(ctx, CatchAll{
		RunID: 1, Zone: "staging.example.com", ProbesTotal: 6,
	}); err != nil {
		t.Fatalf("UpsertCatchAll no-baseline row: %v", err)
	}
	// Idempotent rewrite: the resumed run replaces its own rows.
	if err := db.UpsertCatchAll(ctx, CatchAll{
		RunID: 1, Zone: "example.com", HasBaseline: true,
		Status: 404, Length: 1210, Words: 45, Lines: 12, NormLength: 1186,
		ProbesTotal: 6, ProbesMatch: 6, MatchedHosts: 4,
		Representative: "app.example.com",
	}); err != nil {
		t.Fatalf("UpsertCatchAll rewrite: %v", err)
	}

	rows, err := db.ListCatchAll(ctx, 1, "", 100)
	if err != nil {
		t.Fatalf("ListCatchAll: %v", err)
	}
	if len(rows) != 2 {
		t.Fatalf("expected 2 rows, got %d: %+v", len(rows), rows)
	}
	if rows[0].Zone != "example.com" || !rows[0].HasBaseline {
		t.Fatalf("zone ordering or baseline flag wrong: %+v", rows[0])
	}
	if rows[0].Length != 1210 || rows[0].MatchedHosts != 4 {
		t.Fatalf("rewrite did not replace: %+v", rows[0])
	}
	if rows[1].HasBaseline {
		t.Fatalf("no-baseline row misread: %+v", rows[1])
	}
	if rows[1].Representative != "" {
		t.Fatalf("no-baseline row must carry no representative: %+v", rows[1])
	}
	filtered, err := db.ListCatchAll(ctx, 1, "staging", 100)
	if err != nil {
		t.Fatalf("ListCatchAll query: %v", err)
	}
	if len(filtered) != 1 || filtered[0].Zone != "staging.example.com" {
		t.Fatalf("filtered rows wrong: %+v", filtered)
	}
	// A percent in the filter must match literally, not as a wildcard.
	percent, err := db.ListCatchAll(ctx, 1, "%", 100)
	if err != nil {
		t.Fatalf("ListCatchAll percent query: %v", err)
	}
	if len(percent) != 0 {
		t.Fatalf("percent must escape: %+v", percent)
	}
	other, _ := db.ListCatchAll(ctx, 2, "", 100)
	if len(other) != 0 {
		t.Fatalf("run isolation broken: %+v", other)
	}
}

func TestHealthStatusDerivation(t *testing.T) {
	cases := []struct {
		name      string
		reported  int
		healthErr string
		want      string
	}{
		{"healthy source", 5, "", SourceStatusOK},
		{"quiet but alive", 0, "", SourceStatusEmpty},
		{"dying with partial yield", 2, "rate limited", SourceStatusError},
	}
	for _, test := range cases {
		if got := HealthStatus(test.reported, test.healthErr); got != test.want {
			t.Fatalf("%s: got %q want %q", test.name, got, test.want)
		}
	}
}

// TestScopeReplaceAndList pins the scope table contract: SetScope
// replaces the whole set transactionally, entries land with the
// setting run id, and a clear restores the apex default (no rows).
func TestScopeReplaceAndList(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()

	entries := []ScopeEntry{
		{Entry: "merchant.example.com", Kind: "exact", Mode: "include", SetRunID: 7},
		{Entry: "*.shop.example.com", Kind: "wildcard", Mode: "include", SetRunID: 7},
		{Entry: "192.0.2.0/24", Kind: "cidr", Mode: "include", SetRunID: 7},
		{Entry: "blog.example.com", Kind: "exact", Mode: "exclude", SetRunID: 7},
	}
	if err := db.SetScope(ctx, entries, 7); err != nil {
		t.Fatal(err)
	}
	rows, err := db.ListScope(ctx, "", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 4 {
		t.Fatalf("scope rows %d, want 4: %+v", len(rows), rows)
	}
	modes := map[string]string{}
	for _, row := range rows {
		modes[row.Entry] = row.Mode
	}
	for entry, wantMode := range map[string]string{
		"merchant.example.com": "include",
		"*.shop.example.com":   "include",
		"192.0.2.0/24":         "include",
		"blog.example.com":     "exclude",
	} {
		if modes[entry] != wantMode {
			t.Fatalf("mode lost for %q: got %q, want %q", entry, modes[entry], wantMode)
		}
	}
	// The query filter matches entry substrings literally: a percent
	// in the query must not act as a LIKE wildcard.
	rows, err = db.ListScope(ctx, "merchant", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].Entry != "merchant.example.com" {
		t.Fatalf("query filter wrong: %+v", rows)
	}
	if rows, err = db.ListScope(ctx, "merchant.example%com", 10); err != nil {
		t.Fatal(err)
	} else if len(rows) != 0 {
		t.Fatalf("percent in query must match literally, not as a wildcard: %+v", rows)
	}
	// Replacement: the second set drops the stale entries.
	replacement := []ScopeEntry{
		{Entry: "ops.example.com", Kind: "exact", SetRunID: 8},
		{Entry: "qa.example.com", Kind: "exact", SetRunID: 8},
		{Entry: "www.example.com", Kind: "exact", SetRunID: 8},
	}
	if err := db.SetScope(ctx, replacement, 8); err != nil {
		t.Fatal(err)
	}
	rows, err = db.ListScope(ctx, "", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 3 || rows[0].Entry != "ops.example.com" || rows[0].SetRunID != 8 {
		t.Fatalf("replacement wrong: %+v", rows)
	}
	// The limit caps the rows while keeping entry order.
	if rows, err = db.ListScope(ctx, "", 2); err != nil {
		t.Fatal(err)
	} else if len(rows) != 2 || rows[0].Entry != "ops.example.com" || rows[1].Entry != "qa.example.com" {
		t.Fatalf("limit cap wrong: %+v", rows)
	}
	// Clear: the apex default reads as an empty scope table.
	if err := db.SetScope(ctx, nil, 9); err != nil {
		t.Fatal(err)
	}
	rows, err = db.ListScope(ctx, "", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 0 {
		t.Fatalf("clear left rows: %+v", rows)
	}
}
