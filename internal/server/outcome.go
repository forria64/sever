package server

import (
	"encoding/json"
	"fmt"
	"log/slog"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Outcome statuses: refused means the server understood the call and
// declined it (bad input, missing confirmation, nothing to serve);
// failed means the server tried and something broke underneath.
const (
	StatusRefused = "refused"
	StatusFailed  = "failed"
)

// Refusal and failure reasons are the closed vocabulary a client
// branches on. New reasons join this list; a client never parses the
// free-text message for behavior.
const (
	ReasonInvalidDomain      = "invalid_domain"
	ReasonInvalidScope       = "invalid_scope"
	ReasonInvalidHeaders     = "invalid_headers"
	ReasonInvalidDir         = "invalid_dir"
	ReasonInvalidInput       = "invalid_input"
	ReasonInvalidVocabulary  = "invalid_vocabulary"
	ReasonUnknownSection     = "unknown_section"
	ReasonInvalidDetailGroup = "invalid_detail_group"
	ReasonNotFound           = "not_found"
	ReasonConfirmRequired    = "confirm_required"
	ReasonNoRuns             = "no_runs"
	ReasonInternal           = "internal"
)

// ToolOutcome is the uniform shape every refused or failed tool call
// returns: status separates refusal from failure, reason names the
// kind, message carries the human detail. It travels as the result's
// structured content with IsError set, so structured clients branch
// on the fields and text clients still see the message.
type ToolOutcome struct {
	Status  string `json:"status"`
	Reason  string `json:"reason"`
	Message string `json:"message"`
	Domain  string `json:"domain,omitempty"`
}

// refusedResult builds the refusal result for a declined call.
func refusedResult(reason, domain, message string) *mcp.CallToolResult {
	return outcomeResult(StatusRefused, reason, domain, message)
}

// failedResult builds the generic failure result: the cause is logged
// server-side and the client receives a fixed message.
func failedResult(err error, domain string) *mcp.CallToolResult {
	return failedResultWithMessage(err, domain, "internal failure; see server log")
}

// failedResultWithMessage logs the cause and returns a caller-supplied
// safe message.
func failedResultWithMessage(err error, domain, message string) *mcp.CallToolResult {
	slog.Error("tool call failed", "domain", domain, "error", err)
	return outcomeResult(StatusFailed, ReasonInternal, domain, message)
}

// outcomeResult packs the shape into the wire result. The SDK skips
// its own structured-output population for error results, so the
// outcome is set here by hand - the one place this field is written
// outside the SDK dispatch. The value must be json.RawMessage: a
// plain []byte marshals as a base64 string over the wire, which no
// client can branch on.
func outcomeResult(status, reason, domain, message string) *mcp.CallToolResult {
	outcome := ToolOutcome{
		Status:  status,
		Reason:  reason,
		Message: message,
		Domain:  domain,
	}
	res := &mcp.CallToolResult{
		IsError: true,
		Content: []mcp.Content{&mcp.TextContent{Text: message}},
	}
	data, err := json.Marshal(outcome)
	if err != nil {
		res.Content[0] = &mcp.TextContent{Text: fmt.Sprintf("%s/%s: %s", status, reason, message)}
		return res
	}
	res.StructuredContent = json.RawMessage(data)
	return res
}
