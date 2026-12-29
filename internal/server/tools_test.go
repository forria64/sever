package server

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/forria64/sever/internal/store"
)

func boolPtr(v bool) *bool { return &v }

func optionalBool(v bool) *bool {
	if !v {
		return nil
	}
	return &v
}

func newWireSession(t *testing.T) *mcp.ClientSession {
	t.Helper()
	h := newHarness(t)
	srv := mcp.NewServer(&mcp.Implementation{Name: "sever-test", Version: "0"}, nil)
	h.server.Register(srv)
	serverTransport, clientTransport := mcp.NewInMemoryTransports()
	serverDone := make(chan error, 1)
	go func() { serverDone <- srv.Run(t.Context(), serverTransport) }()
	client := mcp.NewClient(&mcp.Implementation{Name: "test-client", Version: "0"}, nil)
	session, err := client.Connect(t.Context(), clientTransport, nil)
	if err != nil {
		t.Fatalf("client connect: %v", err)
	}
	t.Cleanup(func() {
		_ = session.Close()
		select {
		case err := <-serverDone:
			if err != nil {
				t.Logf("server run: %v", err)
			}
		case <-t.Context().Done():
		}
	})
	return session
}

func wireOutcome(t *testing.T, res *mcp.CallToolResult) ToolOutcome {
	t.Helper()
	if !res.IsError {
		t.Fatalf("want error result: %+v", res)
	}
	wire, err := json.Marshal(res.StructuredContent)
	if err != nil {
		t.Fatalf("structured content marshal: %v", err)
	}
	var outcome ToolOutcome
	if err := json.Unmarshal(wire, &outcome); err != nil {
		t.Fatalf("structured content is not a JSON object: %v (%s)", err, wire)
	}
	return outcome
}

// TestRefusalShapeOnWire drives one refusal through a real MCP client
// session over the in-memory transport and asserts the client sees
// the structured outcome as a JSON object with populated fields, not
// the base64 string a plain []byte marshals into, and not a zero-value
// shape after the wire round-trip. Handler-level decode tests cannot
// catch the wire encoding, which is where it broke first.
func TestRefusalShapeOnWire(t *testing.T) {
	session := newWireSession(t)
	res, err := session.CallTool(t.Context(), &mcp.CallToolParams{
		Name: "view_target",
		Arguments: map[string]any{
			"domain":  "example.com",
			"section": "wallet",
			"query":   "",
			"limit":   5,
		},
	})
	if err != nil {
		t.Fatalf("call: %v", err)
	}
	outcome := wireOutcome(t, res)
	if outcome.Status != StatusRefused || outcome.Reason != ReasonUnknownSection {
		t.Fatalf("outcome = %+v, want refused/unknown_section", outcome)
	}
}

func TestPullBundlesEmptyDirRefusedOnWire(t *testing.T) {
	session := newWireSession(t)
	res, err := session.CallTool(t.Context(), &mcp.CallToolParams{
		Name: "pull_bundles",
		Arguments: map[string]any{
			"domain": "example.com",
			"dir":    "",
		},
	})
	if err != nil {
		t.Fatalf("call: %v", err)
	}
	outcome := wireOutcome(t, res)
	if outcome.Status != StatusRefused || outcome.Reason != ReasonInvalidDir {
		t.Fatalf("outcome = %+v, want refused/invalid_dir", outcome)
	}
}

func TestPullBundlesMissingDirRejectedOnWire(t *testing.T) {
	session := newWireSession(t)
	res, err := session.CallTool(t.Context(), &mcp.CallToolParams{
		Name: "pull_bundles",
		Arguments: map[string]any{
			"domain": "example.com",
		},
	})
	if err == nil && (res == nil || !res.IsError) {
		t.Fatalf("missing dir must be rejected, got err=%v res=%+v", err, res)
	}
}

func TestViewTargetBundlesAndMapsExposeBlobFields(t *testing.T) {
	h := newHarness(t)
	seedPullAssets(t, h.st)
	_, view, err := h.server.viewTarget(t.Context(), nil, viewTargetInput{
		Domain: "example.com", Section: "hosts", Host: "www.example.com",
	})
	if err != nil {
		t.Fatalf("view host detail = %v, %v", view, err)
	}
	raw, err := json.Marshal(view)
	if err != nil {
		t.Fatalf("marshal host detail: %v", err)
	}
	var decoded struct {
		Host struct {
			Groups []struct {
				Name string `json:"name"`
				Rows []struct {
					Values map[string]string `json:"values"`
				} `json:"rows"`
			} `json:"groups"`
		} `json:"host"`
	}
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("decode host detail: %v", err)
	}
	want := map[string][]string{
		"Bundles":     {"BlobHash", "Size"},
		"Source maps": {"BundleURL", "MapURL"},
	}
	found := map[string]bool{}
	for _, group := range decoded.Host.Groups {
		fields, ok := want[group.Name]
		if !ok {
			continue
		}
		found[group.Name] = true
		if len(group.Rows) != 1 {
			t.Fatalf("%s rows = %+v", group.Name, group.Rows)
		}
		for _, field := range fields {
			if value := group.Rows[0].Values[field]; value == "" {
				t.Fatalf("%s row missing %s: %+v", group.Name, field, group.Rows[0].Values)
			}
		}
	}
	for name := range want {
		if !found[name] {
			t.Fatalf("host detail missing group %q", name)
		}
	}
}

func TestRenderSummaryShape(t *testing.T) {
	h := newHarness(t)
	_, _, err := h.server.scout(t.Context(), nil, scoutInput{Domain: "example.com"})
	if err != nil {
		t.Fatalf("scout: %v", err)
	}
	_, out, err := h.server.viewTarget(t.Context(), nil, viewTargetInput{
		Domain: "example.com", Section: "summary",
	})
	if err != nil {
		t.Fatalf("view summary: %v", err)
	}
	normalized := normalizeMap(t, out)
	summary, ok := normalized["summary"].(map[string]any)
	if !ok {
		t.Fatalf("summary payload missing: %v", normalized)
	}
	for _, key := range []string{
		"domain", "apex", "researcher_headers", "scope", "scope_implicit_default",
		"run", "mail_findings", "mail_records", "catch_all", "cats",
	} {
		if _, present := summary[key]; !present {
			t.Fatalf("summary key %q missing: %v", key, summary)
		}
	}
	for _, key := range []string{"source_health", "source_health_truncated"} {
		if _, present := summary[key]; present {
			t.Fatalf("summary key %q must not be present: %v", key, summary)
		}
	}
}

func TestViewTargetHostIPAndLogCursorPaths(t *testing.T) {
	h := newHarness(t)
	ctx := t.Context()
	db, err := h.st.Open(ctx, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if err := db.UpsertSubdomain(ctx, "api.example.com", []string{"test"}, now, 1); err != nil {
		t.Fatal(err)
	}
	if err := db.UpsertDNS(ctx, "api.example.com", "A", "203.0.113.7", 0, 1); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		res, out, err := h.server.logEvent(ctx, nil, logEventInput{
			Domain: "example.com", Phase: "test", Target: "api.example.com",
			Event: "probe", Observed: "ok",
		})
		if err != nil || (res != nil && res.IsError) || out.ID == 0 {
			t.Fatalf("seed log %d: res=%+v out=%+v err=%v", i, res, out, err)
		}
	}
	res, hostOut, err := h.server.viewTarget(ctx, nil, viewTargetInput{
		Domain: "example.com", Section: "hosts", Host: "api.example.com",
	})
	if err != nil || (res != nil && res.IsError) || hostOut.Host == nil {
		t.Fatalf("host detail: res=%+v out=%+v err=%v", res, hostOut, err)
	}
	if len(hostOut.Host.Groups) == 0 {
		t.Fatalf("host detail groups empty: %+v", hostOut.Host)
	}
	res, ipOut, err := h.server.viewTarget(ctx, nil, viewTargetInput{
		Domain: "example.com", Section: "ips", IP: "203.0.113.7",
	})
	if err != nil || (res != nil && res.IsError) || ipOut.IP == nil || len(ipOut.IP.Groups) == 0 {
		t.Fatalf("ip detail: res=%+v out=%+v err=%v", res, ipOut, err)
	}
	res, firstLogs, err := h.server.viewTarget(ctx, nil, viewTargetInput{
		Domain: "example.com", Section: "logs", Limit: 1,
	})
	if err != nil || (res != nil && res.IsError) || firstLogs.Logs == nil || len(firstLogs.Logs.Events) != 1 {
		t.Fatalf("first logs page: res=%+v out=%+v err=%v", res, firstLogs, err)
	}
	if firstLogs.Logs.NextCursor == nil {
		t.Fatal("logs page missing next cursor")
	}
	res, secondLogs, err := h.server.viewTarget(ctx, nil, viewTargetInput{
		Domain: "example.com", Section: "logs", Cursor: *firstLogs.Logs.NextCursor, Limit: 1,
	})
	if err != nil || (res != nil && res.IsError) || secondLogs.Logs == nil || len(secondLogs.Logs.Events) != 1 {
		t.Fatalf("second logs page: res=%+v out=%+v err=%v", res, secondLogs, err)
	}
	if firstLogs.Logs.Events[0].ID <= secondLogs.Logs.Events[0].ID {
		t.Fatalf("cursor did not page older: %+v %+v", firstLogs.Logs.Events, secondLogs.Logs.Events)
	}
}

func TestSectionEnumeration(t *testing.T) {
	h := newHarness(t)
	_, _, err := h.server.scout(t.Context(), nil, scoutInput{Domain: "example.com"})
	if err != nil {
		t.Fatalf("scout: %v", err)
	}
	// Every section the handler accepts; the list must track the
	// viewTarget switch.
	sections := []string{"hosts", "ips", "summary", "logs"}
	for _, section := range sections {
		input := viewTargetInput{Domain: "example.com", Section: section}
		if section != "summary" {
			input.Limit = 5
		}
		res, _, err := h.server.viewTarget(t.Context(), nil, input)
		if err != nil {
			t.Fatalf("section %s: %v", section, err)
		}
		// A section that refuses instead of returning rows fails here:
		// the result payload is the contract, not just the absence of
		// a transport error.
		if res != nil && res.IsError {
			outcome := decodeOutcome(t, res)
			t.Fatalf("section %s returned an error result: %s/%s",
				section, outcome.Status, outcome.Reason)
		}
	}
	for _, old := range []string{"bundles", "maps", "researcher_headers"} {
		res, _, err := h.server.viewTarget(t.Context(), nil, viewTargetInput{
			Domain: "example.com", Section: old,
		})
		if err != nil {
			t.Fatalf("old section %s: %v", old, err)
		}
		if res == nil || !res.IsError {
			t.Fatalf("old section %s must refuse: %+v", old, res)
		}
		outcome := decodeOutcome(t, res)
		if outcome == nil || outcome.Status != StatusRefused || outcome.Reason != ReasonUnknownSection {
			t.Fatalf("old section %s outcome = %+v, want refused/unknown_section", old, outcome)
		}
	}
}

func TestUnknownSectionRefused(t *testing.T) {
	h := newHarness(t)
	res, _, err := h.server.viewTarget(t.Context(), nil, viewTargetInput{
		Domain: "example.com", Section: "wallet",
	})
	if err != nil {
		t.Fatalf("unknown section must refuse, not fail: %v", err)
	}
	if res == nil || !res.IsError {
		t.Fatalf("unknown section must return an error result: %+v", res)
	}
	outcome := decodeOutcome(t, res)
	if outcome.Status != StatusRefused || outcome.Reason != ReasonUnknownSection {
		t.Fatalf("outcome = %+v, want refused/unknown_section", outcome)
	}
	if outcome.Domain != "example.com" {
		t.Fatalf("outcome domain %q, want example.com", outcome.Domain)
	}
}

func TestScoutStoresResearcherHeaders(t *testing.T) {
	h := newHarness(t)
	ctx := t.Context()
	res, _, err := h.server.scout(ctx, nil, scoutInput{
		Domain: "example.com",
		ResearcherHeaders: []researcherHeaderInput{
			{Name: "X-HackerOne-Research", Value: "h1username"},
		},
	})
	if err != nil || (res != nil && res.IsError) {
		t.Fatalf("scout with headers: res=%+v err=%v", res, err)
	}
	h.manager.Cancel("example.com")
	readHeaders := func() []store.ResearcherHeader {
		t.Helper()
		_, view, err := h.server.viewTarget(ctx, nil, viewTargetInput{
			Domain: "example.com", Section: "summary",
		})
		if err != nil {
			t.Fatalf("view summary: view=%+v err=%v", view, err)
		}
		raw, err := json.Marshal(view)
		if err != nil {
			t.Fatal(err)
		}
		var decoded struct {
			Summary struct {
				ResearcherHeaders []store.ResearcherHeader `json:"researcher_headers"`
			} `json:"summary"`
		}
		if err := json.Unmarshal(raw, &decoded); err != nil {
			t.Fatal(err)
		}
		return decoded.Summary.ResearcherHeaders
	}
	first := readHeaders()
	if len(first) != 1 || first[0].Name != "X-HackerOne-Research" || first[0].Value != "h1username" {
		t.Fatalf("stored headers = %+v", first)
	}

	if res, _, err := h.server.scout(ctx, nil, scoutInput{Domain: "example.com"}); err != nil ||
		(res != nil && res.IsError) {
		t.Fatalf("second scout: res=%+v err=%v", res, err)
	}
	second := readHeaders()
	if len(second) != 1 || second[0].Name != first[0].Name || second[0].Value != first[0].Value {
		t.Fatalf("headers did not survive omission: %+v", second)
	}

	invalid := newHarness(t)
	res, _, err = invalid.server.scout(ctx, nil, scoutInput{
		Domain: "example.com",
		ResearcherHeaders: []researcherHeaderInput{
			{Name: "Bad Header", Value: "x"},
		},
	})
	if err != nil {
		t.Fatalf("invalid header scout: %v", err)
	}
	outcome := decodeOutcome(t, res)
	if outcome == nil || outcome.Status != StatusRefused || outcome.Reason != ReasonInvalidHeaders {
		t.Fatalf("outcome = %+v, want refused/invalid_headers", outcome)
	}
}

func TestLogsMissingTargetRefused(t *testing.T) {
	h := newHarness(t)
	res, _, err := h.server.logs(t.Context(), nil, logsInput{Domain: "nosuch.example.org"})
	if err != nil {
		t.Fatalf("logs must not fail: %v", err)
	}
	if res == nil || !res.IsError {
		t.Fatalf("missing target must refuse: %+v", res)
	}
	outcome := decodeOutcome(t, res)
	if outcome == nil || outcome.Status != StatusRefused || outcome.Reason != ReasonNoRuns {
		t.Fatalf("outcome = %+v, want refused/no_runs", outcome)
	}
	exists, err := h.st.Exists("nosuch.example.org")
	if err != nil || exists {
		t.Fatalf("logs created a target database: exists=%v err=%v", exists, err)
	}
}

func TestLogsNoRunsReturnsAgentEntries(t *testing.T) {
	h := newHarness(t)
	ctx := t.Context()
	if _, _, err := h.server.logEvent(ctx, nil, logEventInput{
		Domain: "example.com", Phase: "due-diligence", Target: "api.example.com",
		Event: "reviewed scope", Observed: "flat wildcard allowed",
	}); err != nil {
		t.Fatalf("logEvent: %v", err)
	}
	res, out, err := h.server.logs(ctx, nil, logsInput{Domain: "example.com"})
	if err != nil || (res != nil && res.IsError) {
		t.Fatalf("logs: res=%+v err=%v", res, err)
	}
	if len(out.Events) != 1 || out.Events[0].Source != store.LogSourceAgent {
		t.Fatalf("agent entries lost without a run: %+v", out.Events)
	}
}

func TestLogEventCreatesTargetAndDerivesScope(t *testing.T) {
	h := newHarness(t)
	ctx := t.Context()
	refs := []store.LogRef{{Kind: "url", Value: "https://api.example.com/v1/users?id=1"}}
	res, out, err := h.server.logEvent(ctx, nil, logEventInput{
		Domain: "example.com", Phase: "test", Target: "api.example.com",
		Event: "probed id", Observed: "500 error", Refs: refs,
	})
	if err != nil || (res != nil && res.IsError) {
		t.Fatalf("logEvent: res=%+v err=%v", res, err)
	}
	if out.ID == 0 || out.Source != store.LogSourceAgent || out.Scope != store.LogScopeInScope {
		t.Fatalf("logEvent output = %+v", out)
	}
	if len(out.Refs) != 1 || out.Refs[0] != refs[0] {
		t.Fatalf("refs = %+v, want %+v", out.Refs, refs)
	}

	_, logsOut, err := h.server.logs(ctx, nil, logsInput{Domain: "example.com", Source: "agent"})
	if err != nil {
		t.Fatalf("logs: %v", err)
	}
	if len(logsOut.Events) != 1 {
		t.Fatalf("events = %+v, want one", logsOut.Events)
	}
	event := logsOut.Events[0]
	if event.ID != out.ID || event.Source != store.LogSourceAgent ||
		event.Phase != "test" || event.Host != "api.example.com" ||
		event.Event != "probed id" || event.Detail != "500 error" ||
		event.Scope != store.LogScopeInScope || len(event.Refs) != 1 {
		t.Fatalf("stored event = %+v", event)
	}
	raw, err := json.Marshal(event)
	if err != nil {
		t.Fatalf("marshal event: %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("unmarshal event: %v", err)
	}
	for key, want := range map[string]string{
		"target": "api.example.com", "event": "probed id", "observed": "500 error",
		"source": "agent", "phase": "test", "scope": "in-scope",
	} {
		if decoded[key] != want {
			t.Fatalf("wire key %q = %v, want %q (event %+v)", key, decoded[key], want, decoded)
		}
	}

	for _, tc := range []struct {
		target string
		scope  string
	}{
		{"other.example.org", store.LogScopeOutOfScope},
		{"scope review", store.LogScopePassive},
		{".example.com", store.LogScopePassive},
		{"a..example.com", store.LogScopePassive},
		{"-bad.example.com", store.LogScopePassive},
	} {
		_, scoped, err := h.server.logEvent(ctx, nil, logEventInput{
			Domain: "example.com", Phase: "test", Target: tc.target,
			Event: "probe", Observed: "none",
		})
		if err != nil {
			t.Fatalf("logEvent(%q): %v", tc.target, err)
		}
		if scoped.Scope != tc.scope {
			t.Fatalf("scope(%q) = %q, want %q", tc.target, scoped.Scope, tc.scope)
		}
	}
}

func TestLogEventScopeUsesStoredAllowlist(t *testing.T) {
	h := newHarness(t)
	ctx := t.Context()
	db, err := h.st.Open(ctx, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SetScope(ctx, []store.ScopeEntry{
		{Entry: "*.example.com", Kind: "wildcard", Mode: "include"},
		{Entry: "admin.example.com", Kind: "exact", Mode: "exclude"},
	}, 0); err != nil {
		_ = db.Close()
		t.Fatal(err)
	}
	_ = db.Close()
	for _, tc := range []struct {
		target string
		scope  string
	}{
		{"api.example.com", store.LogScopeInScope},
		{"admin.example.com", store.LogScopeOutOfScope},
	} {
		_, out, err := h.server.logEvent(ctx, nil, logEventInput{
			Domain: "example.com", Phase: "test", Target: tc.target,
			Event: "probe", Observed: "none",
		})
		if err != nil {
			t.Fatalf("logEvent(%q): %v", tc.target, err)
		}
		if out.Scope != tc.scope {
			t.Fatalf("scope(%q) = %q, want %q", tc.target, out.Scope, tc.scope)
		}
	}
}

func TestLogEventCapsAndRefTrimming(t *testing.T) {
	h := newHarness(t)
	ctx := t.Context()
	h.cfg.Logs.MaxEntryBytes = 10
	res, _, err := h.server.logEvent(ctx, nil, logEventInput{
		Domain: "example.com", Phase: "test", Target: "api.example.com",
		Event: "probe value too long", Observed: "none",
	})
	if err != nil {
		t.Fatalf("logEvent: %v", err)
	}
	if outcome := decodeOutcome(t, res); outcome == nil || outcome.Reason != ReasonInvalidInput {
		t.Fatalf("oversized entry outcome = %+v", outcome)
	}

	h.cfg.Logs.MaxEntryBytes = 1000
	h.cfg.Logs.MaxRefs = 1
	res, _, err = h.server.logEvent(ctx, nil, logEventInput{
		Domain: "example.com", Phase: "test", Target: "api.example.com",
		Event: "probe", Observed: "none",
		Refs: []store.LogRef{{Kind: "url", Value: "a"}, {Kind: "url", Value: "b"}},
	})
	if err != nil {
		t.Fatalf("logEvent: %v", err)
	}
	if outcome := decodeOutcome(t, res); outcome == nil || outcome.Reason != ReasonInvalidInput {
		t.Fatalf("too many refs outcome = %+v", outcome)
	}

	h.cfg.Logs.MaxRefs = 10
	h.cfg.Logs.MaxRefBytes = 3
	res, _, err = h.server.logEvent(ctx, nil, logEventInput{
		Domain: "example.com", Phase: "test", Target: "api.example.com",
		Event: "probe", Observed: "none",
		Refs: []store.LogRef{{Kind: "url", Value: "abcd"}},
	})
	if err != nil {
		t.Fatalf("logEvent: %v", err)
	}
	if outcome := decodeOutcome(t, res); outcome == nil || outcome.Reason != ReasonInvalidInput {
		t.Fatalf("oversized ref outcome = %+v", outcome)
	}

	h.cfg.Logs.MaxRefBytes = 100
	_, out, err := h.server.logEvent(ctx, nil, logEventInput{
		Domain: "example.com", Phase: "test", Target: "api.example.com",
		Event: "probe", Observed: "none",
		Refs: []store.LogRef{{Kind: " url ", Value: " /v1 "}},
	})
	if err != nil {
		t.Fatalf("logEvent trimmed: %v", err)
	}
	if len(out.Refs) != 1 || out.Refs[0].Kind != "url" || out.Refs[0].Value != "/v1" {
		t.Fatalf("refs not trimmed: %+v", out.Refs)
	}
}

func TestLogEventValidationRefusals(t *testing.T) {
	h := newHarness(t)
	valid := logEventInput{
		Domain: "example.com", Phase: "test", Target: "api.example.com",
		Event: "probe", Observed: "none",
	}
	cases := []struct {
		name   string
		mutate func(*logEventInput)
		reason string
	}{
		{"invalid domain", func(in *logEventInput) { in.Domain = "bad//domain" }, ReasonInvalidDomain},
		{"invalid phase", func(in *logEventInput) { in.Phase = "later" }, ReasonInvalidVocabulary},
		{"missing target", func(in *logEventInput) { in.Target = " " }, ReasonInvalidInput},
		{"missing event", func(in *logEventInput) { in.Event = "" }, ReasonInvalidInput},
		{"missing observed", func(in *logEventInput) { in.Observed = "" }, ReasonInvalidInput},
		{"invalid ref", func(in *logEventInput) { in.Refs = []store.LogRef{{Kind: "url"}} }, ReasonInvalidInput},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			input := valid
			tc.mutate(&input)
			res, _, err := h.server.logEvent(t.Context(), nil, input)
			if err != nil {
				t.Fatalf("logEvent: %v", err)
			}
			outcome := decodeOutcome(t, res)
			if outcome == nil || outcome.Status != StatusRefused || outcome.Reason != tc.reason {
				t.Fatalf("outcome = %+v, want refused/%s", outcome, tc.reason)
			}
		})
	}
}

func TestLogsFiltersAndPaging(t *testing.T) {
	h := newHarness(t)
	ctx := t.Context()
	base := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	db, err := h.st.Open(ctx, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	run1, err := db.StartRun(ctx, base)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AddLogEvent(ctx, run1, base, "discovery", "info",
		"old.example.org", "old event", "old detail"); err != nil {
		t.Fatal(err)
	}
	run2, err := db.StartRun(ctx, base.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AddLogEvent(ctx, run2, base.Add(2*time.Minute), "surface", "warn",
		"shop.example.com", "crawl failed", "100% timeout"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.AddAgentLogEvent(ctx, base.Add(3*time.Minute), store.AgentLogAppend{
		Phase: "test", Target: "api.example.com", Event: "probed id",
		Observed: "deadline", Scope: store.LogScopeInScope,
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	read := func(input logsInput) logsOutput {
		t.Helper()
		input.Domain = "example.com"
		res, out, err := h.server.logs(ctx, nil, input)
		if err != nil || (res != nil && res.IsError) {
			t.Fatalf("logs(%+v): res=%+v err=%v", input, res, err)
		}
		return out
	}

	defaults := read(logsInput{})
	if len(defaults.Events) != 3 {
		t.Fatalf("default events = %+v, want both server runs plus agent", defaults.Events)
	}
	if defaults.Events[0].Source != store.LogSourceAgent ||
		!strings.HasSuffix(defaults.Events[1].Event, "crawl failed") ||
		!strings.HasSuffix(defaults.Events[2].Event, "old event") {
		t.Fatalf("default order = %+v", defaults.Events)
	}

	if got := read(logsInput{Source: "server"}); len(got.Events) != 2 ||
		!strings.HasSuffix(got.Events[0].Event, "crawl failed") ||
		!strings.HasSuffix(got.Events[1].Event, "old event") {
		t.Fatalf("source server = %+v", got.Events)
	}
	if got := read(logsInput{Source: "server", AllRuns: boolPtr(true)}); len(got.Events) != 2 {
		t.Fatalf("all_runs source server = %+v", got.Events)
	}
	if got := read(logsInput{Run: run1}); len(got.Events) != 2 ||
		!strings.HasSuffix(got.Events[1].Event, "old event") {
		t.Fatalf("run filter = %+v", got.Events)
	}

	for _, tc := range []struct {
		name  string
		input logsInput
		want  int
	}{
		{"phase", logsInput{Phase: "test"}, 1},
		{"query marker", logsInput{Query: "[surface] [warn]"}, 1},
		{"scope in scope", logsInput{Scope: "in-scope"}, 2},
		{"scope out of scope", logsInput{Scope: "out-of-scope"}, 1},
		{"target", logsInput{Target: "shop.example.com"}, 1},
		{"query escapes", logsInput{Query: "%"}, 1},
		{"since until", logsInput{AllRuns: boolPtr(true), Since: base.Add(time.Minute).Format(time.RFC3339),
			Until: base.Add(3 * time.Minute).Format(time.RFC3339)}, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := read(tc.input); len(got.Events) != tc.want {
				t.Fatalf("events = %+v, want %d", got.Events, tc.want)
			}
		})
	}

	page := read(logsInput{Limit: 1})
	if len(page.Events) != 1 || page.NextCursor == nil {
		t.Fatalf("first page = %+v, want one event and a cursor", page)
	}
	next := read(logsInput{Cursor: *page.NextCursor, Limit: 1})
	if len(next.Events) != 1 || next.Events[0].ID >= page.Events[0].ID {
		t.Fatalf("second page = %+v", next.Events)
	}
	if next.NextCursor == nil {
		t.Fatal("second page missing cursor")
	}
	last := read(logsInput{Cursor: *next.NextCursor, Limit: 1})
	if len(last.Events) != 1 || last.NextCursor != nil {
		t.Fatalf("final page = %+v cursor=%v", last.Events, last.NextCursor)
	}

	for _, tc := range []struct {
		name   string
		input  logsInput
		reason string
	}{
		{"run and all_runs", logsInput{Run: 1, AllRuns: boolPtr(true)}, ReasonInvalidInput},
		{"negative run", logsInput{Run: -1}, ReasonInvalidInput},
		{"negative run with all_runs", logsInput{Run: -1, AllRuns: boolPtr(true)}, ReasonInvalidInput},
		{"bad source", logsInput{Source: "bogus"}, ReasonInvalidVocabulary},
		{"bad phase", logsInput{Phase: "bogus"}, ReasonInvalidVocabulary},
		{"bad scope", logsInput{Scope: "bogus"}, ReasonInvalidVocabulary},
		{"bad since", logsInput{Since: "yesterday"}, ReasonInvalidInput},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := tc.input
			input.Domain = "example.com"
			res, _, err := h.server.logs(ctx, nil, input)
			if err != nil {
				t.Fatalf("logs: %v", err)
			}
			outcome := decodeOutcome(t, res)
			if outcome == nil || outcome.Status != StatusRefused || outcome.Reason != tc.reason {
				t.Fatalf("outcome = %+v, want refused/%s", outcome, tc.reason)
			}
		})
	}
}

func TestLimitCapEnforced(t *testing.T) {
	h := newHarness(t)
	h.cfg.Storage.MaxSectionRecords = 2
	ctx := t.Context()
	db, err := h.st.Open(ctx, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"a.example.com", "b.example.com", "c.example.com"} {
		if err := db.UpsertSubdomain(ctx, host, []string{"test"}, time.Now(), 1); err != nil {
			_ = db.Close()
			t.Fatal(err)
		}
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	res, out, err := h.server.viewTarget(ctx, nil, viewTargetInput{
		Domain: "example.com", Section: "hosts", Limit: 1,
	})
	if err != nil || (res != nil && res.IsError) {
		t.Fatalf("limit 1 hosts: res=%+v err=%v", res, err)
	}
	if out.Hosts == nil || len(out.Hosts.Rows) != 1 || !out.Hosts.Truncated || out.Hosts.Total != 3 {
		t.Fatalf("limit 1 hosts = %+v", out.Hosts)
	}
	res, out, err = h.server.viewTarget(ctx, nil, viewTargetInput{
		Domain: "example.com", Section: "hosts",
		Limit: h.cfg.Storage.MaxSectionRecords * 10,
	})
	if err != nil || (res != nil && res.IsError) || out.Hosts == nil ||
		len(out.Hosts.Rows) != h.cfg.Storage.MaxSectionRecords ||
		!out.Hosts.Truncated || out.Hosts.Total != 3 {
		t.Fatalf("oversized limit hosts = %+v, err=%v res=%+v", out.Hosts, err, res)
	}
}

func TestClearAllSemantics(t *testing.T) {
	h := newHarness(t)
	if _, _, err := h.server.scout(t.Context(), nil, scoutInput{Domain: "a.example.com"}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := h.server.scout(t.Context(), nil, scoutInput{Domain: "b.example.com"}); err != nil {
		t.Fatal(err)
	}
	_, out, err := h.server.clearTargets(t.Context(), nil, clearTargetsInput{
		Domain: "all", Confirm: true,
	})
	if err != nil {
		t.Fatalf("clear all: %v", err)
	}
	deletedList := out.Deleted
	// Both probe inputs promote to the same apex via PSL, so exactly
	// one database exists.
	if len(deletedList) != 1 || deletedList[0] != "example.com" {
		t.Fatalf("clear-all deleted wrong set: %v", deletedList)
	}
	domains, err := h.st.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(domains) != 0 {
		t.Fatalf("clear-all left databases: %v", domains)
	}
}
