package server

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// normalizeMap round-trips the handler output through JSON so shape
// assertions work uniformly over typed slices.
func normalizeMap(t *testing.T, value any) map[string]any {
	t.Helper()
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("normalize encode: %v", err)
	}
	var out map[string]any
	if err := json.Unmarshal(encoded, &out); err != nil {
		t.Fatalf("normalize decode: %v", err)
	}
	return out
}

//go:embed ops.json
var opsActiveJSON []byte

//go:embed ops_after.json
var opsAfterJSON []byte

// TestToolLifecycle runs the two JSON op tables against the in-process
// baseline: the same handlers the MCP SDK binds. The active-run table
// holds one blocked run so duplicate and status assertions are
// deterministic; the post-run table settles every spawned run before
// the next op so scoped starts and refusals do not race the runner.
func TestToolLifecycle(t *testing.T) {
	active := newHarnessWithRunner(t, blockingRunner{})
	runLifecycleOps(t, active, decodeLifecycleOps(t, opsActiveJSON, "ops.json"), nil)
	active.manager.CancelAll()
	after := newHarness(t)
	runLifecycleOps(t, after, decodeLifecycleOps(t, opsAfterJSON, "ops_after.json"),
		after.manager.CancelAll)
}

func decodeLifecycleOps(t *testing.T, data []byte, name string) []op {
	t.Helper()
	var ops []op
	if err := json.Unmarshal(data, &ops); err != nil {
		t.Fatalf("%s decode: %v", name, err)
	}
	if len(ops) == 0 {
		t.Fatalf("%s op table is empty", name)
	}
	return ops
}

// runLifecycleOps runs one op table in order; settle, when set, runs
// after each op so the next op observes a finished run.
func runLifecycleOps(t *testing.T, h *harness, ops []op, settle func()) {
	t.Helper()
	for _, test := range ops {
		test := test
		t.Run(test.Name, func(t *testing.T) {
			err := h.runOp(test)
			if settle != nil {
				settle()
			}
			checkWant(t, test.Want, h, err)
		})
	}
}

// decodeOutcome extracts the structured refusal/failure shape from an
// error result; nil for a success result. The structured value must
// be json.RawMessage: a plain []byte marshals as a base64 string on
// the wire, which structured clients cannot branch on.
func decodeOutcome(t *testing.T, res *mcp.CallToolResult) *ToolOutcome {
	t.Helper()
	if res == nil || !res.IsError {
		return nil
	}
	raw, ok := res.StructuredContent.(json.RawMessage)
	if !ok {
		t.Fatalf("structured content type %T, want json.RawMessage", res.StructuredContent)
	}
	var outcome ToolOutcome
	if err := json.Unmarshal(raw, &outcome); err != nil {
		t.Fatalf("outcome decode: %v", err)
	}
	return &outcome
}

// runOp dispatches one op row through the same handler functions the
// SDK tool bindings call.
func (h *harness) runOp(test op) error {
	h.lastOutcome = nil
	switch test.Tool {
	case "scout":
		res, out, err := h.server.scout(context.Background(), nil, scoutInput{
			Domain: test.Domain, InScope: test.InScope, OutOfScope: test.OutScope,
			ResearcherHeaders: test.ResearcherHeaders,
		})
		if err != nil {
			return err
		}
		h.lastOutcome = decodeOutcome(h.t, res)
		h.t.Logf("scout: domain=%s run_id=%d", out.Domain, out.RunID)
		h.lastScout = &out
		return nil
	case "list_targets":
		res, out, err := h.server.listTargets(context.Background(), nil, listTargetsInput{})
		if err != nil {
			return err
		}
		h.lastOutcome = decodeOutcome(h.t, res)
		h.lastList = out.Targets
		return nil
	case "target_status":
		res, out, err := h.server.targetStatus(context.Background(), nil, targetStatusInput{
			Domain: test.Domain,
		})
		if err != nil {
			return err
		}
		h.lastOutcome = decodeOutcome(h.t, res)
		h.lastStatus = out
		return nil
	case "view_target":
		res, out, err := h.server.viewTarget(context.Background(), nil, viewTargetInput{
			Domain: test.Domain, Section: test.Section, Host: test.Host, IP: test.IP,
			Query: test.Query, Cursor: test.Cursor, Limit: test.Limit,
		})
		if err != nil {
			return err
		}
		h.lastOutcome = decodeOutcome(h.t, res)
		h.lastView = normalizeMap(h.t, out)
		return nil
	case "logs":
		res, out, err := h.server.logs(context.Background(), nil, logsInput{
			Domain: test.Domain, Run: test.Run, AllRuns: optionalBool(test.AllRuns),
			Source: test.Source, Phase: test.Phase, Scope: test.Scope, Target: test.Target,
			Query: test.Query, Since: test.Since, Until: test.Until,
			Cursor: test.Cursor, Limit: test.Limit,
		})
		if err != nil {
			return err
		}
		h.lastOutcome = decodeOutcome(h.t, res)
		h.lastLogs = normalizeMap(h.t, map[string]any{
			"events":      out.Events,
			"next_cursor": out.NextCursor,
		})
		return nil
	case "log_event":
		res, out, err := h.server.logEvent(context.Background(), nil, logEventInput{
			Domain: test.Domain, Phase: test.Phase, Target: test.Target,
			Event: test.Event, Observed: test.Observed, Refs: test.Refs,
		})
		if err != nil {
			return err
		}
		h.lastOutcome = decodeOutcome(h.t, res)
		h.lastLogEvent = normalizeMap(h.t, map[string]any{
			"id": out.ID, "ts": out.TS, "source": out.Source,
			"phase": out.Phase, "target": out.Target, "event": out.Event,
			"observed": out.Observed, "scope": out.Scope, "refs": out.Refs,
		})
		return nil
	case "clear_targets":
		res, out, err := h.server.clearTargets(context.Background(), nil, clearTargetsInput{
			Domain: test.Domain, Confirm: test.Confirm,
		})
		if err != nil {
			return err
		}
		h.lastOutcome = decodeOutcome(h.t, res)
		h.lastClear = normalizeMap(h.t, out)
		return nil
	default:
		return fmt.Errorf("unknown tool %q", test.Tool)
	}
}

// checkWant evaluates the expected shape for one op row.
func checkWant(t *testing.T, want map[string]any, h *harness, opErr error) {
	t.Helper()
	if opErr != nil {
		t.Fatalf("unexpected error: %v", opErr)
	}
	for key, expected := range want {
		got, ok := h.lookup(key)
		if !ok {
			t.Fatalf("key %q missing from output", key)
		}
		switch expectedValue := expected.(type) {
		case string:
			if toString(got) != expectedValue {
				t.Fatalf("key %q: got %q want %q", key, toString(got), expectedValue)
			}
		case float64:
			if toInt(got) != int(expectedValue) {
				t.Fatalf("key %q: got %v want %v", key, got, expectedValue)
			}
		case []any:
			gotList, ok := got.([]any)
			if !ok || len(gotList) != len(expectedValue) {
				t.Fatalf("key %q: got %v want %v", key, got, expectedValue)
			}
			for i := range expectedValue {
				if toString(gotList[i]) != toString(expectedValue[i]) {
					t.Fatalf("key %q[%d]: got %v want %v", key, i, gotList[i], expectedValue[i])
				}
			}
		default:
			t.Fatalf("unsupported want type for key %q: %T", key, expected)
		}
	}
}

// lookup resolves a want key against the last op's output.
func (h *harness) lookup(key string) (any, bool) {
	switch key {
	case "outcome_status":
		if h.lastOutcome == nil {
			return nil, false
		}
		return h.lastOutcome.Status, true
	case "outcome_reason":
		if h.lastOutcome == nil {
			return nil, false
		}
		return h.lastOutcome.Reason, true
	case "status":
		if h.lastScout == nil {
			return nil, false
		}
		return h.lastScout.Status, true
	case "count":
		return len(h.lastList), true
	case "state":
		if h.lastStatus.Stage != "" || h.lastStatus.RunID != 0 {
			return h.lastStatus.State, true
		}
		if len(h.lastList) == 0 {
			return nil, false
		}
		return h.lastList[0].State, true
	case "stage":
		return h.lastStatus.Stage, true
	case "done":
		return h.lastStatus.Done, true
	case "total":
		return h.lastStatus.Total, true
	case "domain":
		if value, ok := h.lastView["domain"]; ok {
			return value, true
		}
		if summary, ok := h.lastView["summary"].(map[string]any); ok {
			if value, ok := summary["domain"]; ok {
				return value, true
			}
		}
		return nil, false
	case "rows":
		for _, key := range []string{"hosts", "ips"} {
			if container, ok := h.lastView[key].(map[string]any); ok {
				if rows, ok := container["rows"].([]any); ok {
					return len(rows), true
				}
				if rows, present := container["rows"]; present && rows == nil {
					return 0, true
				}
			}
		}
		if value, present := h.lastView["rows"]; present {
			if rows, ok := value.([]any); ok {
				return len(rows), true
			}
			if value == nil {
				return 0, true
			}
		}
		return nil, false
	case "view_events":
		if logs, ok := h.lastView["logs"].(map[string]any); ok {
			if events, ok := logs["events"].([]any); ok {
				return len(events), true
			}
			if events, present := logs["events"]; present && events == nil {
				return 0, true
			}
		}
		return nil, false
	case "scope":
		if summary, ok := h.lastView["summary"].(map[string]any); ok {
			if scope, ok := summary["scope"].([]any); ok {
				return len(scope), true
			}
		}
		return nil, false
	case "events":
		if value, present := h.lastLogs["events"]; present {
			if events, ok := value.([]any); ok {
				return len(events), true
			}
			if value == nil {
				return 0, true
			}
		}
		return nil, false
	case "log_scope":
		if value, ok := h.lastLogEvent["scope"]; ok {
			return value, true
		}
		return nil, false
	case "log_source":
		if value, ok := h.lastLogEvent["source"]; ok {
			return value, true
		}
		return nil, false
	case "deleted":
		if value, ok := h.lastClear["deleted"]; ok {
			return value, true
		}
		return nil, false
	}
	return nil, false
}

func toString(value any) string {
	switch v := value.(type) {
	case string:
		return v
	default:
		return fmt.Sprintf("%v", v)
	}
}

func toInt(value any) int {
	switch v := value.(type) {
	case int:
		return v
	case float64:
		return int(v)
	case int64:
		return int(v)
	default:
		return -1
	}
}
