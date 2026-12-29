package jobs

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/forria64/sever/internal/config"
	"github.com/forria64/sever/internal/cve"
	"github.com/forria64/sever/internal/fetch"
	"github.com/forria64/sever/internal/gate"
	"github.com/forria64/sever/internal/scope"
	"github.com/forria64/sever/internal/signatures"
	"github.com/forria64/sever/internal/store"
)

func TestBundleMiningCapWarningReportsSkippedCounts(t *testing.T) {
	cfg, err := config.LoadDefault()
	if err != nil {
		t.Fatal(err)
	}
	cfg.Surface.MaxFormsPerPage = 0
	cfg.Surface.MaxFormFieldsPerForm = 1
	db, runID := newSummaryTestDB(t)
	matcher, err := scope.Parse([]string{"*.example.com"}, nil, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	miner := &recordingMiner{
		db: db, matcher: matcher, sigs: &signatures.Sets{}, cfg: cfg, runID: runID,
		progress: Progress{Store: db, RunID: runID},
	}
	body := []byte(`onSubmit(()=>{}); const f={name:"username",name:"password"}`)
	miner.Bundle(context.Background(), "https://api.example.com/app.js",
		"api.example.com", body, 200, false, "")
	event := findServerEvent(t, db, runID, "mining cap reached")
	if !strings.Contains(event.Detail, "form_fields=1") {
		t.Fatalf("mining cap detail = %q, want form_fields=1", event.Detail)
	}
}

func TestScopeSeedUsesDiscoveryStageLabel(t *testing.T) {
	runner, db := evidenceTestRunner(t)
	ctx := context.Background()
	matcher, err := scope.Parse([]string{"api.example.com"}, nil, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	runID, err := db.StartRun(ctx, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	progress := Progress{Store: db, RunID: runID}
	if err := runner.seedScopeHosts(ctx, db, matcher, "example.com", runID, progress); err != nil {
		t.Fatal(err)
	}
	event := findServerEvent(t, db, runID, "scope seeds")
	if !strings.Contains(event.Event, "[discovery]") || strings.Contains(event.Event, "[scout]") {
		t.Fatalf("scope seed envelope = %q, want discovery stage", event.Event)
	}
}

func TestProgressLogDerivesScopeAndStageEnvelope(t *testing.T) {
	db, runID := newSummaryTestDB(t)
	ctx := context.Background()
	if err := db.SetScope(ctx, []store.ScopeEntry{
		{Entry: "*.example.com", Kind: "wildcard", Mode: "include"},
	}, runID); err != nil {
		t.Fatal(err)
	}
	progress := Progress{
		Store: db, RunID: runID, Domain: "example.com",
		Scope: db.NewLogScopeResolver("example.com"),
	}
	progress.Logf(ctx, "discovery", "info", "api.example.com", "in scope", "detail")
	progress.Logf(ctx, "discovery", "warn", "other.example.org", "out of scope", "detail")
	events, _, err := db.ListLogEvents(ctx, store.LogFilter{ServerRunID: &runID, Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	scopes := map[string]string{}
	for _, event := range events {
		scopes[event.Host] = event.Scope
	}
	if scopes["api.example.com"] != store.LogScopeInScope || scopes["other.example.org"] != store.LogScopeOutOfScope {
		t.Fatalf("progress scopes = %+v", scopes)
	}
	for _, event := range events {
		if !strings.Contains(event.Event, "[discovery]") {
			t.Fatalf("progress event envelope = %q", event.Event)
		}
	}
}

func TestTakeoverPersistsPartialResultsOnCancellation(t *testing.T) {
	cfg, err := config.LoadDefault()
	if err != nil {
		t.Fatal(err)
	}
	db, runID := newSummaryTestDB(t)
	ctx, cancel := context.WithCancel(context.Background())
	now := time.Now()
	for _, host := range []string{"a.example.com", "b.example.com"} {
		if err := db.UpsertSubdomain(ctx, host, []string{"test"}, now, runID); err != nil {
			t.Fatal(err)
		}
		if err := db.UpsertDNS(ctx, host, "CNAME", "dangling.example.net", 0, runID); err != nil {
			t.Fatal(err)
		}
	}
	client := fetch.New(fetch.Config{})
	client.HTTP.Transport = cancelTransport{cancel: cancel}
	sets := &signatures.Sets{Attribution: []signatures.AttributionEntry{{
		Name: "dangling", CNAMESuffix: "dangling.example.net",
		Fingerprints: []string{"claim"}, Viability: signatures.ViabilityViable,
	}}}
	runner := &StageRunner{Deps: StageDeps{
		Config: cfg, Sigs: sets, Fetch: client, Resolver: catchAllResolver{},
	}}
	decisions := []gate.Decision{
		{Hostname: "a.example.com", Class: gate.ClassCustomer, Action: gate.ActionFull},
		{Hostname: "b.example.com", Class: gate.ClassCustomer, Action: gate.ActionFull},
	}
	progress := Progress{Store: db, RunID: runID}
	err = runner.stageTakeover(ctx, db, runID, progress, decisions, "example.com")
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("stageTakeover error = %v, want context.Canceled", err)
	}
	rows, err := db.ListTakeover(context.Background(), 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 {
		t.Fatalf("partial takeover rows = %+v, want one persisted row", rows)
	}
	findServerEvent(t, db, runID, "takeover done")
}

type cancelTransport struct {
	cancel context.CancelFunc
}

func (t cancelTransport) RoundTrip(*http.Request) (*http.Response, error) {
	t.cancel()
	return nil, errors.New("request cancelled by test")
}

func TestStageCVERecordsHostOriginsForInvestigatedProducts(t *testing.T) {
	cfg, err := config.LoadDefault()
	if err != nil {
		t.Fatal(err)
	}
	db, runID := newSummaryTestDB(t)
	ctx := context.Background()
	if err := db.UpsertTechVersion(ctx, store.TechVersion{
		Product: "example", Version: "1.2.3",
		Source: "asset_url", SourceURL: "https://api.example.com/app.js",
	}, runID); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost:
			_ = json.NewEncoder(w).Encode(map[string]any{"results": []any{}})
		case r.URL.Query().Get("keywordSearch") != "":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"vulnerabilities": []map[string]any{{"cve": map[string]any{
					"id": "CVE-2024-0002", "published": "2024-01-01",
					"descriptions": []map[string]any{{"lang": "en", "value": "bad"}},
					"metrics":      map[string]any{},
				}}},
			})
		case r.URL.Query().Get("cve") != "":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": []any{}})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{"vulnerabilities": []any{}})
		}
	}))
	defer server.Close()
	passer := &cve.Passer{
		HTTP: server.Client(), NVDBase: server.URL, CIRCLBase: server.URL,
		OSVBase: server.URL, EPSSBase: server.URL, KEVBase: server.URL, NpmsBase: server.URL,
	}
	runner := &StageRunner{Deps: StageDeps{
		Config: cfg, Sigs: &signatures.Sets{}, Passer: passer,
	}}
	progress := Progress{Store: db, RunID: runID}
	if err := runner.stageCVE(ctx, db, Domain("example.com"), progress, runID); err != nil {
		t.Fatalf("stageCVE: %v", err)
	}
	groups, err := db.HostDetailGroups(ctx, "api.example.com", store.DetailQuery{Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, group := range groups {
		if group.Name != "CVEs" {
			continue
		}
		for _, row := range group.Rows {
			if row.Values["CVE"] == "CVE-2024-0002" && row.Values["Product"] == "example" {
				found = true
			}
		}
	}
	if !found {
		t.Fatalf("host origin CVE row missing from groups: %+v", groups)
	}
}
