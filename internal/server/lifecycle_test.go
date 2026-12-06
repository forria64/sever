package server

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// normalizeMap round-trips the handler output through JSON so shape
// assertions work uniformly over typed slices.
func normalizeMap(t *testing.T, value map[string]any) map[string]any {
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
var opsTableJSON []byte

// TestToolLifecycle runs the JSON op table against the in-process
// baseline: the same handlers the MCP SDK binds. The ops table is the
// lifecycle core; shape-identical assertions on every row.
func TestToolLifecycle(t *testing.T) {
	var ops []op
	if err := json.Unmarshal(opsTableJSON, &ops); err != nil {
		t.Fatalf("ops.json decode: %v", err)
	}
	if len(ops) == 0 {
		t.Fatal("op table is empty")
	}
	h := newHarness(t)
	for _, test := range ops {
		test := test
		t.Run(test.Name, func(t *testing.T) {
			err := h.runOp(test)
			checkWant(t, test.Want, h, err)
		})
	}
}

// runOp dispatches one op row through the same handler functions the
// SDK tool bindings call.
func (h *harness) runOp(test op) error {
	switch test.Tool {
	case "probe":
		_, out, err := h.server.probe(context.Background(), nil, probeInput{Domain: test.Domain})
		if err != nil {
			return err
		}
		h.t.Logf("probe: domain=%s run_id=%d", out.Domain, out.RunID)
		h.lastProbe = &out
		return nil
	case "list_targets":
		_, rows, err := h.server.listTargets(context.Background(), nil, listTargetsInput{})
		if err != nil {
			return err
		}
		h.lastList = rows
		return nil
	case "view_target":
		_, out, err := h.server.viewTarget(context.Background(), nil, viewTargetInput{
			Domain: test.Domain, Section: test.Section, Query: test.Query, Limit: test.Limit,
		})
		if err != nil {
			return err
		}
		h.lastView = normalizeMap(h.t, out)
		return nil
	case "logs":
		_, out, err := h.server.logs(context.Background(), nil, logsInput{
			Domain: test.Domain, Tail: test.Tail,
		})
		if err != nil {
			return err
		}
		h.lastLogs = normalizeMap(h.t, out)
		return nil
	case "clear_targets":
		_, out, err := h.server.clearTargets(context.Background(), nil, clearTargetsInput{
			Domain: test.Domain, Confirm: test.Confirm,
		})
		if err != nil {
			return err
		}
		h.lastClear = normalizeMap(h.t, out)
		return nil
	default:
		return fmt.Errorf("unknown tool %q", test.Tool)
	}
}

// checkWant evaluates the expected shape for one op row.
func checkWant(t *testing.T, want map[string]any, h *harness, opErr error) {
	t.Helper()
	if message, hasError := want["error"]; hasError {
		if opErr == nil {
			t.Fatalf("expected error containing %q, got none", message)
		}
		if !strings.Contains(opErr.Error(), toString(message)) {
			t.Fatalf("error mismatch: %v", opErr)
		}
		return
	}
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
		default:
			t.Fatalf("unsupported want type for key %q: %T", key, expected)
		}
	}
}

// lookup resolves a want key against the last op's output.
func (h *harness) lookup(key string) (any, bool) {
	switch key {
	case "status":
		if h.lastProbe == nil {
			return nil, false
		}
		return h.lastProbe.Status, true
	case "count":
		return len(h.lastList), true
	case "state":
		if len(h.lastList) == 0 {
			return nil, false
		}
		return h.lastList[0].State, true
	case "domain":
		if value, ok := h.lastView["domain"]; ok {
			return value, true
		}
		return nil, false
	case "rows":
		if value, present := h.lastView["rows"]; present {
			if rows, ok := value.([]any); ok {
				return len(rows), true
			}
			if value == nil {
				return 0, true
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
