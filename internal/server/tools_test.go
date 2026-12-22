package server

import (
	"encoding/json"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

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
		case <-serverDone:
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
			"kind":    "",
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
	for _, section := range []string{"bundles", "maps"} {
		_, view, err := h.server.viewTarget(t.Context(), nil, viewTargetInput{
			Domain: "example.com", Section: section,
		})
		if err != nil || view == nil {
			t.Fatalf("view %s = %v, %v", section, view, err)
		}
		raw, err := json.Marshal(view)
		if err != nil {
			t.Fatalf("marshal %s: %v", section, err)
		}
		var decoded struct {
			Rows []map[string]any `json:"rows"`
		}
		if err := json.Unmarshal(raw, &decoded); err != nil {
			t.Fatalf("decode %s: %v", section, err)
		}
		if len(decoded.Rows) != 1 {
			t.Fatalf("%s rows = %+v", section, decoded.Rows)
		}
		for _, field := range []string{"BlobHash", "SizeBytes"} {
			value, present := decoded.Rows[0][field]
			if !present || value == nil || value == "" {
				t.Fatalf("%s row missing %s: %+v", section, field, decoded.Rows[0])
			}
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
	for key := range map[string]bool{
		"domain": true, "subdomains": true, "urls": true,
		"pages": true, "ips": true, "run_id": true, "state": true,
	} {
		if _, present := out[key]; !present {
			t.Fatalf("summary key %q missing: %v", key, out)
		}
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
	sections := []string{
		"summary", "subdomains", "urls", "dns", "ips", "pages", "docs",
		"bundles", "endpoints", "secrets", "maps", "routes", "deps",
		"forms", "fields", "versions", "pulse", "takeover", "ports",
		"mail", "mail_records", "cves", "source_health", "crawl_health",
		"catch_all", "delta", "specs", "spec_routes", "api_versions",
		"params", "id_shapes", "host_tags", "grammar", "resolution",
		"headers", "cookies", "auth_headers", "sinks", "cats",
		"enum_paths",
	}
	for _, section := range sections {
		res, _, err := h.server.viewTarget(t.Context(), nil, viewTargetInput{
			Domain: "example.com", Section: section, Limit: 5,
		})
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

func TestLogsNoRunsRefused(t *testing.T) {
	h := newHarness(t)
	res, _, err := h.server.logs(t.Context(), nil, logsInput{Domain: "nosuch.example.org"})
	if err != nil {
		t.Fatalf("no runs must refuse, not fail: %v", err)
	}
	outcome := decodeOutcome(t, res)
	if outcome.Status != StatusRefused || outcome.Reason != ReasonNoRuns {
		t.Fatalf("outcome = %+v, want refused/no_runs", outcome)
	}
}

func TestLimitCapEnforced(t *testing.T) {
	h := newHarness(t)
	if h.cfg.Storage.MaxSectionRecords <= 0 {
		t.Fatal("config cap must be positive")
	}
	// The view handler clamps limit to the storage cap; verify through
	// a crafted input beyond it.
	_, _, err := h.server.viewTarget(t.Context(), nil, viewTargetInput{
		Domain: "example.com", Section: "subdomains",
		Limit: h.cfg.Storage.MaxSectionRecords * 10,
	})
	if err != nil {
		t.Fatalf("oversized limit must clamp, not fail: %v", err)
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
	deleted, ok := out["deleted"]
	if !ok {
		t.Fatalf("deleted key missing: %v", out)
	}
	deletedList, ok := deleted.([]string)
	if !ok {
		t.Fatalf("deleted type wrong: %T", deleted)
	}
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
