package store

import (
	"context"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestAppendLogEventEnforcesSourceInvariants(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	runID, err := db.StartRun(ctx, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)

	validServer := LogAppend{
		Source: LogSourceServer, RunID: runID, TS: now,
		Phase: LogPhaseScout, Stage: "discovery", Level: "warn",
		Target: "api.example.com", Event: "crawl failed", Observed: "timeout",
		Scope: LogScopeInScope,
	}
	if _, err := db.AppendLogEvent(ctx, validServer); err != nil {
		t.Fatalf("valid server append: %v", err)
	}
	validAgent := LogAppend{
		Source: LogSourceAgent, TS: now, Phase: LogPhaseTest,
		Target: "api.example.com", Event: "probed id", Observed: "500",
		Scope: LogScopeInScope, Refs: []LogRef{{Kind: "url", Value: "https://api.example.com/"}},
	}
	if _, err := db.AppendLogEvent(ctx, validAgent); err != nil {
		t.Fatalf("valid agent append: %v", err)
	}

	agentBase := LogAppend{
		Source: LogSourceAgent, Phase: LogPhaseTest, Target: "api.example.com",
		Event: "x", Observed: "y", Scope: LogScopeInScope,
	}
	withAgent := func(edit func(*LogAppend)) LogAppend {
		entry := agentBase
		edit(&entry)
		return entry
	}
	serverWithPhase := validServer
	serverWithPhase.Phase = LogPhaseTest
	serverNoRun := validServer
	serverNoRun.RunID = 0
	serverNoPhase := validServer
	serverNoPhase.Phase = ""
	serverNoEvent := validServer
	serverNoEvent.Event = ""
	serverNoStage := validServer
	serverNoStage.Stage = ""
	serverNoLevel := validServer
	serverNoLevel.Level = ""
	serverNoScope := validServer
	serverNoScope.Scope = ""
	prefixed := validServer
	prefixed.Event = "[run 1] [discovery] [warn] crawl failed"

	bad := []struct {
		name  string
		entry LogAppend
	}{
		{"unknown source", LogAppend{Source: "other", RunID: runID, Event: "x"}},
		{"server without run", serverNoRun},
		{"server wrong phase", serverWithPhase},
		{"server without phase", serverNoPhase},
		{"server without event", serverNoEvent},
		{"server without stage", serverNoStage},
		{"server without level", serverNoLevel},
		{"server without scope", serverNoScope},
		{"agent with run", withAgent(func(e *LogAppend) { e.RunID = runID })},
		{"agent without phase", withAgent(func(e *LogAppend) { e.Phase = "" })},
		{"agent without target", withAgent(func(e *LogAppend) { e.Target = "" })},
		{"agent without scope", withAgent(func(e *LogAppend) { e.Scope = "" })},
		{"agent invalid phase", withAgent(func(e *LogAppend) { e.Phase = "other" })},
		{"agent invalid scope", withAgent(func(e *LogAppend) { e.Scope = "elsewhere" })},
		{"agent invalid ref", withAgent(func(e *LogAppend) { e.Refs = []LogRef{{Kind: "url"}} })},
		{"agent event too long", withAgent(func(e *LogAppend) {
			e.Event = strings.Repeat("x", db.logLimits.MaxAgentEventChars+1)
		})},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := db.AppendLogEvent(ctx, tc.entry); err == nil {
				t.Fatalf("invalid append accepted: %+v", tc.entry)
			}
		})
	}

	if err := db.AddLogEvent(ctx, runID, now, "surface", "warn",
		"www.example.com", "crawl failed", "timeout"); err != nil {
		t.Fatalf("AddLogEvent: %v", err)
	}
	events, _, err := db.ListLogEvents(ctx, LogFilter{Limit: 10})
	if err != nil {
		t.Fatalf("ListLogEvents: %v", err)
	}
	if len(events) != 3 {
		t.Fatalf("events = %d, want 3: %+v", len(events), events)
	}
	var agent, server, added LogEvent
	serverEvent := "[run " + strconv.FormatInt(runID, 10) + "] [discovery] [warn] crawl failed"
	addedEvent := "[run " + strconv.FormatInt(runID, 10) + "] [surface] [warn] crawl failed"
	for _, event := range events {
		switch {
		case event.Source == LogSourceAgent:
			agent = event
		case event.Event == serverEvent:
			server = event
		case event.Event == addedEvent:
			added = event
		}
	}
	if agent.Phase != LogPhaseTest || agent.RunID != 0 || len(agent.Refs) != 1 {
		t.Fatalf("agent row wrong: %+v", agent)
	}
	if server.Phase != LogPhaseScout || server.RunID != runID || server.Scope != LogScopeInScope {
		t.Fatalf("server row wrong: %+v", server)
	}
	if added.Scope != LogScopeInScope {
		t.Fatalf("AddLogEvent row did not derive scope: %+v", added)
	}
	if server.Event != serverEvent {
		t.Fatalf("server envelope missing: %q", server.Event)
	}
	if _, err := db.AppendLogEvent(ctx, prefixed); err == nil {
		t.Fatal("preformatted server event accepted")
	}
	agentScout := agentBase
	agentScout.Phase = LogPhaseScout
	if _, err := db.AppendLogEvent(ctx, agentScout); err != nil {
		t.Fatalf("agent scout phase: %v", err)
	}
	agentBoundary := agentBase
	agentBoundary.Event = strings.Repeat("x", db.logLimits.MaxAgentEventChars)
	if _, err := db.AppendLogEvent(ctx, agentBoundary); err != nil {
		t.Fatalf("agent event at character cap: %v", err)
	}
	events, _, err = db.ListLogEvents(ctx, LogFilter{Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	for _, event := range events {
		if strings.Count(event.Event, "[run ") > 1 {
			t.Fatal("server event envelope duplicated")
		}
	}
}

func TestLogScopeVerdictIPsUnderHostnameScope(t *testing.T) {
	db := openTestDB(t)
	defer func() { _ = db.Close() }()
	ctx := context.Background()
	if err := db.SetScope(ctx, []ScopeEntry{
		{Entry: "*.example.com", Kind: "wildcard", Mode: "include"},
		{Entry: "203.0.113.0/24", Kind: "cidr", Mode: "exclude"},
	}, 1); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		target string
		want   string
	}{
		{"www.example.com", LogScopeInScope},
		{"other.example.org", LogScopeOutOfScope},
		{"198.51.100.20", LogScopePassive},
		{"192.0.2.20", LogScopePassive},
		{"203.0.113.9", LogScopeOutOfScope},
		{"https://www.example.com/path", LogScopeInScope},
		{"", LogScopePassive},
	} {
		got, err := db.LogScopeForTarget(ctx, "example.com", tc.target)
		if err != nil {
			t.Fatalf("LogScopeForTarget(%q): %v", tc.target, err)
		}
		if got != tc.want {
			t.Fatalf("scope(%q) = %q, want %q", tc.target, got, tc.want)
		}
	}
}
