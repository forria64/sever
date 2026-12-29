package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/forria64/sever/internal/jobs"
	"github.com/forria64/sever/internal/query"
	"github.com/forria64/sever/internal/store"
)

func validLogPhase(value string) bool {
	return query.IsValidLogPhase(value)
}

func validLogScope(value string) bool {
	return query.IsValidLogScope(value)
}

func validLogSource(value string) bool {
	return query.IsValidLogSource(value)
}

// logEventInput is one agent-authored target log entry. Scope is
// derived by the server from the accepted target scope.
type logEventInput struct {
	Domain   string         `json:"domain" jsonschema:"the target domain"`
	Phase    string         `json:"phase" jsonschema:"scout | due-diligence | capture | test | report"`
	Target   string         `json:"target" jsonschema:"the exact asset touched: host, URL, or IP"`
	Event    string         `json:"event" jsonschema:"what was done within the configured cap; detail goes in observed"`
	Observed string         `json:"observed" jsonschema:"what came back, facts only"`
	Refs     []store.LogRef `json:"refs,omitempty" jsonschema:"optional typed evidence references"`
}

// logEventOutput is the stored agent entry returned to the caller.
type logEventOutput struct {
	ID       int64          `json:"id"`
	TS       string         `json:"ts"`
	Source   string         `json:"source"`
	RunID    int64          `json:"run_id"`
	Phase    string         `json:"phase"`
	Target   string         `json:"target"`
	Event    string         `json:"event"`
	Observed string         `json:"observed"`
	Scope    string         `json:"scope"`
	Refs     []store.LogRef `json:"refs"`
}

func (s *Server) logEvent(
	ctx context.Context, _ *mcp.CallToolRequest, input logEventInput,
) (*mcp.CallToolResult, logEventOutput, error) {
	domain, err := jobs.NormalizeDomain(input.Domain)
	if err != nil {
		return refusedResult(ReasonInvalidDomain, input.Domain, err.Error()), logEventOutput{}, nil
	}
	if !validLogPhase(input.Phase) {
		return refusedResult(ReasonInvalidVocabulary, string(domain),
			fmt.Sprintf("invalid phase %q; valid values: scout, due-diligence, "+
				"capture, test, report", input.Phase)), logEventOutput{}, nil
	}
	target := strings.TrimSpace(input.Target)
	event := strings.TrimSpace(input.Event)
	observed := strings.TrimSpace(input.Observed)
	if target == "" || event == "" || observed == "" {
		return refusedResult(ReasonInvalidInput, string(domain),
			"target, event, and observed are required"), logEventOutput{}, nil
	}
	if utf8.RuneCountInString(event) > s.Config.Logs.MaxEventChars {
		return refusedResult(ReasonInvalidInput, string(domain),
				fmt.Sprintf("event exceeds %d characters; state what was done in one "+
					"short sentence and put detail in observed", s.Config.Logs.MaxEventChars)),
			logEventOutput{}, nil
	}
	if len(input.Refs) > s.Config.Logs.MaxRefs {
		return refusedResult(ReasonInvalidInput, string(domain),
				fmt.Sprintf("at most %d refs allowed", s.Config.Logs.MaxRefs)),
			logEventOutput{}, nil
	}
	refs := make([]store.LogRef, 0, len(input.Refs))
	for _, ref := range input.Refs {
		kind := strings.TrimSpace(ref.Kind)
		value := strings.TrimSpace(ref.Value)
		if kind == "" || value == "" {
			return refusedResult(ReasonInvalidInput, string(domain),
				"each ref requires a non-empty kind and value"), logEventOutput{}, nil
		}
		if len(kind) > s.Config.Logs.MaxRefBytes || len(value) > s.Config.Logs.MaxRefBytes {
			return refusedResult(ReasonInvalidInput, string(domain),
				fmt.Sprintf("ref kind and value must each be at most %d bytes",
					s.Config.Logs.MaxRefBytes)), logEventOutput{}, nil
		}
		refs = append(refs, store.LogRef{Kind: kind, Value: value})
	}

	db, err := s.Store.Open(ctx, string(domain))
	if err != nil {
		return failedResult(err, string(domain)), logEventOutput{}, nil
	}
	defer func() { _ = db.Close() }()

	scopeVerdict, err := db.LogScopeForTarget(ctx, string(domain), target)
	if err != nil {
		return failedResult(err, string(domain)), logEventOutput{}, nil
	}
	entryBytes := len(target) + len(event) + len(observed) + len(input.Phase) +
		len(scopeVerdict) + len(store.LogSourceAgent)
	if len(refs) > 0 {
		encoded, marshalErr := json.Marshal(refs)
		if marshalErr != nil {
			return failedResult(marshalErr, string(domain)), logEventOutput{}, nil
		}
		entryBytes += len(encoded)
	}
	if entryBytes > s.Config.Logs.MaxEntryBytes {
		return refusedResult(ReasonInvalidInput, string(domain),
				fmt.Sprintf("entry exceeds %d bytes", s.Config.Logs.MaxEntryBytes)),
			logEventOutput{}, nil
	}

	now := time.Now()
	id, err := db.AddAgentLogEvent(ctx, now, store.AgentLogAppend{
		Phase: input.Phase, Target: target, Event: event,
		Observed: observed, Scope: scopeVerdict, Refs: refs,
	})
	if err != nil {
		return failedResult(err, string(domain)), logEventOutput{}, nil
	}
	return nil, logEventOutput{
		ID:       id,
		TS:       now.UTC().Format(time.RFC3339Nano),
		Source:   store.LogSourceAgent,
		Phase:    input.Phase,
		Target:   target,
		Event:    event,
		Observed: observed,
		Scope:    scopeVerdict,
		Refs:     refs,
	}, nil
}

// logsInput filters the target log. Recent-first order is fixed;
// cursor is the last seen event id and limit is the page size.
type logsInput struct {
	Domain  string `json:"domain" jsonschema:"the target domain"`
	Run     int64  `json:"run,omitempty" jsonschema:"run id; narrows server rows to one run"`
	AllRuns *bool  `json:"all_runs,omitempty" jsonschema:"include every run (default); false means latest"`
	Source  string `json:"source,omitempty" jsonschema:"all | server | agent"`
	Phase   string `json:"phase,omitempty" jsonschema:"optional phase filter"`
	Scope   string `json:"scope,omitempty" jsonschema:"optional derived scope filter"`
	Target  string `json:"target,omitempty" jsonschema:"optional exact target filter"`
	Query   string `json:"query,omitempty" jsonschema:"optional substring over target, event, and observed"`
	Since   string `json:"since,omitempty" jsonschema:"optional RFC3339 lower time bound"`
	Until   string `json:"until,omitempty" jsonschema:"optional RFC3339 upper time bound"`
	Cursor  int64  `json:"cursor,omitempty" jsonschema:"last seen event id; returns older events"`
	Limit   int    `json:"limit,omitempty" jsonschema:"page size, defaults to fetch.default_log_tail"`
}

// logsOutput is the shared recent-first log page type used by both the
// logs tool and the view_target logs view.
type logsOutput = query.LogsView

func (s *Server) logs(
	ctx context.Context, _ *mcp.CallToolRequest, input logsInput,
) (*mcp.CallToolResult, logsOutput, error) {
	domain, err := jobs.NormalizeDomain(input.Domain)
	if err != nil {
		return refusedResult(ReasonInvalidDomain, input.Domain, err.Error()), logsOutput{}, nil
	}
	if input.Run < 0 {
		return refusedResult(ReasonInvalidInput, string(domain),
			"run must not be negative"), logsOutput{}, nil
	}
	allRuns := true
	if input.AllRuns != nil {
		allRuns = *input.AllRuns
	}
	if allRuns && input.AllRuns != nil && input.Run != 0 {
		return refusedResult(ReasonInvalidInput, string(domain),
			"run and all_runs cannot both be set"), logsOutput{}, nil
	}
	if input.Run != 0 {
		allRuns = false
	}
	if input.Cursor < 0 || input.Limit < 0 {
		return refusedResult(ReasonInvalidInput, string(domain),
			"cursor and limit must not be negative"), logsOutput{}, nil
	}
	source := input.Source
	if source == "" {
		source = store.LogSourceAll
	}
	if !validLogSource(source) {
		return refusedResult(ReasonInvalidVocabulary, string(domain),
				fmt.Sprintf("invalid source %q; valid values: all, server, agent", input.Source)),
			logsOutput{}, nil
	}
	if input.Phase != "" && !validLogPhase(input.Phase) {
		return refusedResult(ReasonInvalidVocabulary, string(domain),
			fmt.Sprintf("invalid phase %q", input.Phase)), logsOutput{}, nil
	}
	if input.Scope != "" && !validLogScope(input.Scope) {
		return refusedResult(ReasonInvalidVocabulary, string(domain),
			fmt.Sprintf("invalid scope %q", input.Scope)), logsOutput{}, nil
	}
	var since, until time.Time
	if input.Since != "" {
		since, err = time.Parse(time.RFC3339, input.Since)
		if err != nil {
			return refusedResult(ReasonInvalidInput, string(domain),
				fmt.Sprintf("invalid since %q: %v", input.Since, err)), logsOutput{}, nil
		}
	}
	if input.Until != "" {
		until, err = time.Parse(time.RFC3339, input.Until)
		if err != nil {
			return refusedResult(ReasonInvalidInput, string(domain),
				fmt.Sprintf("invalid until %q: %v", input.Until, err)), logsOutput{}, nil
		}
	}

	reader := query.New(s.Store, query.OptionsFromConfig(s.Config))
	target, err := reader.OpenReadOnly(ctx, string(domain))
	if err != nil {
		if errors.Is(err, query.ErrNoStoredTarget) {
			return refusedResult(ReasonNoRuns, string(domain),
				fmt.Sprintf("no stored target for %s", domain)), logsOutput{}, nil
		}
		return failedResult(err, string(domain)), logsOutput{}, nil
	}
	defer func() { _ = target.Close() }()

	view, err := target.LogsQuery(ctx, query.LogQuery{
		Run:        input.Run,
		AllRuns:    allRuns,
		LatestOnly: !allRuns && input.Run == 0,
		Source:     source,
		Phase:      input.Phase,
		Scope:      input.Scope,
		Target:     input.Target,
		Query:      input.Query,
		Since:      since,
		Until:      until,
		Cursor:     input.Cursor,
		Limit:      input.Limit,
	})
	if err != nil {
		return failedResult(err, string(domain)), logsOutput{}, nil
	}
	if view.Events == nil {
		view.Events = make([]store.LogEvent, 0)
	}
	return nil, view, nil
}
