package server

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/forria64/sever/internal/jobs"
	"github.com/forria64/sever/internal/scope"
	"github.com/forria64/sever/internal/store"
)

func validLogPhase(value string) bool {
	switch value {
	case store.LogPhaseDueDiligence, store.LogPhaseCapture, store.LogPhaseTest,
		store.LogPhaseReport:
		return true
	}
	return false
}

func validLogScope(value string) bool {
	switch value {
	case store.LogScopeInScope, store.LogScopeOutOfScope, store.LogScopePassive:
		return true
	}
	return false
}

func validLogSource(value string) bool {
	switch value {
	case store.LogSourceAll, store.LogSourceServer, store.LogSourceAgent:
		return true
	}
	return false
}

func validLogLevel(value string) bool {
	switch value {
	case "debug", "info", "warn", "error":
		return true
	}
	return false
}

// logEventInput is one agent-authored target log entry. Scope is
// derived by the server from the accepted target scope.
type logEventInput struct {
	Domain   string         `json:"domain" jsonschema:"the target domain"`
	Phase    string         `json:"phase" jsonschema:"due-diligence | capture | test | report"`
	Target   string         `json:"target" jsonschema:"the exact asset touched: host, URL, or IP"`
	Event    string         `json:"event" jsonschema:"what was done, one sentence"`
	Observed string         `json:"observed" jsonschema:"what came back, facts only"`
	Refs     []store.LogRef `json:"refs,omitempty" jsonschema:"optional typed evidence references"`
}

// logEventOutput is the stored agent entry returned to the caller.
type logEventOutput struct {
	ID       int64          `json:"id"`
	TS       string         `json:"ts"`
	Source   string         `json:"source"`
	Phase    string         `json:"phase"`
	Target   string         `json:"target"`
	Event    string         `json:"event"`
	Observed string         `json:"observed"`
	Scope    string         `json:"scope"`
	Refs     []store.LogRef `json:"refs,omitempty"`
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
			fmt.Sprintf("invalid phase %q; valid values: due-diligence, capture, "+
				"test, report", input.Phase)), logEventOutput{}, nil
	}
	target := strings.TrimSpace(input.Target)
	event := strings.TrimSpace(input.Event)
	observed := strings.TrimSpace(input.Observed)
	if target == "" || event == "" || observed == "" {
		return refusedResult(ReasonInvalidInput, string(domain),
			"target, event, and observed are required"), logEventOutput{}, nil
	}
	if len(target)+len(event)+len(observed) > s.Config.Logs.MaxEntryBytes {
		return refusedResult(ReasonInvalidInput, string(domain),
				fmt.Sprintf("entry exceeds %d bytes", s.Config.Logs.MaxEntryBytes)),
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

	scopeVerdict, err := deriveLogScope(ctx, db, string(domain), target)
	if err != nil {
		return failedResult(err, string(domain)), logEventOutput{}, nil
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
	Run     int64  `json:"run,omitempty" jsonschema:"run id; default latest run for server rows"`
	AllRuns bool   `json:"all_runs,omitempty" jsonschema:"include server rows from every run"`
	Source  string `json:"source,omitempty" jsonschema:"all | server | agent"`
	Phase   string `json:"phase,omitempty" jsonschema:"optional agent phase filter"`
	Stage   string `json:"stage,omitempty" jsonschema:"optional pipeline stage filter"`
	Level   string `json:"level,omitempty" jsonschema:"optional server level filter"`
	Scope   string `json:"scope,omitempty" jsonschema:"optional derived scope filter"`
	Target  string `json:"target,omitempty" jsonschema:"optional exact target filter"`
	Query   string `json:"query,omitempty" jsonschema:"optional substring over target, event, and observed"`
	Since   string `json:"since,omitempty" jsonschema:"optional RFC3339 lower time bound"`
	Until   string `json:"until,omitempty" jsonschema:"optional RFC3339 upper time bound"`
	Cursor  int64  `json:"cursor,omitempty" jsonschema:"last seen event id; returns older events"`
	Limit   int    `json:"limit,omitempty" jsonschema:"page size, defaults to fetch.default_log_tail"`
}

// logsOutput is one recent-first page of the target log.
type logsOutput struct {
	Events     []store.LogEvent `json:"events"`
	NextCursor *int64           `json:"next_cursor"`
}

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
	if input.AllRuns && input.Run != 0 {
		return refusedResult(ReasonInvalidInput, string(domain),
			"run and all_runs cannot both be set"), logsOutput{}, nil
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
	level := strings.ToLower(strings.TrimSpace(input.Level))
	if level != "" && !validLogLevel(level) {
		return refusedResult(ReasonInvalidVocabulary, string(domain),
				fmt.Sprintf("invalid level %q; valid values: debug, info, warn, error", input.Level)),
			logsOutput{}, nil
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

	limit := input.Limit
	if limit == 0 {
		limit = s.Config.Fetch.DefaultLogTail
	}
	if limit > s.Config.Storage.MaxSectionRecords {
		limit = s.Config.Storage.MaxSectionRecords
	}

	exists, err := s.Store.Exists(string(domain))
	if err != nil {
		return failedResult(err, string(domain)), logsOutput{}, nil
	}
	if !exists {
		return refusedResult(ReasonNoRuns, string(domain),
			fmt.Sprintf("no stored target for %s", domain)), logsOutput{}, nil
	}
	db, err := s.Store.Open(ctx, string(domain))
	if err != nil {
		return failedResult(err, string(domain)), logsOutput{}, nil
	}
	defer func() { _ = db.Close() }()

	var serverRunID *int64
	if !input.AllRuns {
		runID := input.Run
		if runID == 0 {
			latest, latestErr := db.LatestRun(ctx)
			switch {
			case latestErr == nil:
				runID = latest.ID
			case errors.Is(latestErr, sql.ErrNoRows):
				runID = 0
			default:
				return failedResult(latestErr, string(domain)), logsOutput{}, nil
			}
		}
		serverRunID = &runID
	}

	events, hasMore, err := db.ListLogEvents(ctx, store.LogFilter{
		Source:      source,
		ServerRunID: serverRunID,
		Phase:       input.Phase,
		Stage:       input.Stage,
		Level:       level,
		Scope:       input.Scope,
		Target:      input.Target,
		Query:       input.Query,
		Since:       since,
		Until:       until,
		Cursor:      input.Cursor,
		Limit:       limit,
	})
	if err != nil {
		return failedResult(err, string(domain)), logsOutput{}, nil
	}
	out := logsOutput{Events: events}
	if hasMore && len(events) > 0 {
		cursor := events[len(events)-1].ID
		out.NextCursor = &cursor
	}
	return nil, out, nil
}

func deriveLogScope(ctx context.Context, db *store.DB, domain, target string) (string, error) {
	entries, err := db.ListAllScope(ctx)
	if err != nil {
		return "", err
	}
	apex, err := scope.ApexDomain(domain)
	if err != nil {
		return "", fmt.Errorf("scope apex: %w", err)
	}
	includes := make([]string, 0, len(entries))
	excludes := make([]string, 0, len(entries))
	for _, entry := range entries {
		if entry.Mode == string(scope.ModeExclude) {
			excludes = append(excludes, entry.Entry)
			continue
		}
		includes = append(includes, entry.Entry)
	}
	matcher, err := scope.Parse(includes, excludes, apex)
	if err != nil {
		return "", fmt.Errorf("stored scope: %w", err)
	}
	host, ok := targetHost(target)
	if !ok {
		return store.LogScopePassive, nil
	}
	if addr, addrErr := netip.ParseAddr(host); addrErr == nil {
		if matcher.MatchesIP(addr) {
			return store.LogScopeInScope, nil
		}
		return store.LogScopeOutOfScope, nil
	}
	if matcher.MatchesHost(host) {
		return store.LogScopeInScope, nil
	}
	return store.LogScopeOutOfScope, nil
}

func targetHost(target string) (string, bool) {
	target = strings.TrimSpace(target)
	if target == "" {
		return "", false
	}
	if strings.HasPrefix(target, "[") && strings.HasSuffix(target, "]") {
		target = target[1 : len(target)-1]
	}
	if addr, err := netip.ParseAddr(target); err == nil {
		return addr.String(), true
	}
	if strings.Contains(target, "://") {
		parsed, err := url.Parse(target)
		if err != nil {
			return "", false
		}
		return normalizeTargetHost(parsed.Hostname())
	}
	if index := strings.IndexAny(target, "/?#"); index >= 0 {
		target = target[:index]
	}
	if host, _, err := net.SplitHostPort(target); err == nil {
		target = host
	}
	return normalizeTargetHost(target)
}

func normalizeTargetHost(host string) (string, bool) {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if host == "" {
		return "", false
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.String(), true
	}
	if !strings.Contains(host, ".") {
		return "", false
	}
	for _, r := range host {
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' && r != '.' {
			return "", false
		}
	}
	if !validTargetHostname(host) {
		return "", false
	}
	return host, true
}

func validTargetHostname(host string) bool {
	if len(host) > 253 || strings.HasPrefix(host, ".") ||
		strings.HasSuffix(host, ".") || strings.Contains(host, "..") {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 ||
			strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return false
		}
	}
	return true
}
