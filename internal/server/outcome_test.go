package server

import (
	"errors"
	"strings"
	"testing"
)

func TestFailedResultReturnsInternalReasonWithoutCause(t *testing.T) {
	result := failedResult(
		errors.New("dial tcp 192.0.2.1:443: secret internal detail"), "example.com")
	outcome := decodeOutcome(t, result)
	if outcome == nil {
		t.Fatal("missing structured outcome")
	}
	if outcome.Status != StatusFailed || outcome.Reason != ReasonInternal {
		t.Fatalf("outcome = %+v, want failed/%s", outcome, ReasonInternal)
	}
	if outcome.Domain != "example.com" {
		t.Fatalf("domain = %q, want example.com", outcome.Domain)
	}
	if outcome.Message != "internal failure; see server log" {
		t.Fatalf("message = %q", outcome.Message)
	}
	if strings.Contains(outcome.Message, "192.0.2.1") || strings.Contains(outcome.Message, "secret") {
		t.Fatalf("message leaked internal cause: %q", outcome.Message)
	}
}

func TestFailedResultWithMessageKeepsSafeMessage(t *testing.T) {
	result := failedResultWithMessage(
		errors.New("blob hash mismatch detail"), "example.com", "stored blob unavailable")
	outcome := decodeOutcome(t, result)
	if outcome == nil {
		t.Fatal("missing structured outcome")
	}
	if outcome.Status != StatusFailed || outcome.Reason != ReasonInternal ||
		outcome.Message != "stored blob unavailable" {
		t.Fatalf("outcome = %+v, want failed/%s with the safe message", outcome, ReasonInternal)
	}
	if strings.Contains(outcome.Message, "hash mismatch") {
		t.Fatalf("message leaked internal cause: %q", outcome.Message)
	}
}
