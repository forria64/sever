package tui

import (
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/forria64/sever/internal/query"
)

func TestLogFilterPanelParsingAndCancel(t *testing.T) {
	logs := newLogsState()
	logs.runs = []query.Run{{ID: 4}, {ID: 3}}
	logs.openPanel()
	logs.panelField = logPanelSource
	cycleLogPanelField(&logs, 1)
	if logs.filter.Source != query.LogSourceServer {
		t.Fatalf("source = %q", logs.filter.Source)
	}
	logs.panelField = logPanelAllRuns
	if !logs.filter.AllRuns {
		t.Fatal("default filter must cover all runs")
	}
	cycleLogPanelField(&logs, 1)
	if logs.filter.AllRuns {
		t.Fatal("all_runs not toggled off")
	}
	logs.panelField = logPanelRun
	cycleLogPanelField(&logs, 1)
	if logs.filter.Run != 4 {
		t.Fatalf("run = %d, want 4", logs.filter.Run)
	}
	logs.panelField = logPanelPhase
	cycleLogPanelField(&logs, 1)
	if logs.filter.Phase != query.LogPhases[0] {
		t.Fatalf("phase = %q", logs.filter.Phase)
	}
	logs.panelField = logPanelSince
	logs.panelEditing = true
	logs.panelInput = "not-a-time"
	setLogPanelText(&logs, logPanelSince, logs.panelInput)
	logs.panelEditing = false
	if logs.applyPanel() {
		t.Fatal("invalid since accepted")
	}
	if logs.panelError == "" {
		t.Fatal("invalid since did not set panel error")
	}
	logs.sinceText = "2026-12-26T10:00:00Z"
	logs.untilText = "2026-12-26T11:00:30Z"
	if !logs.applyPanel() {
		t.Fatalf("valid times rejected: %s", logs.panelError)
	}
	if logs.filter.Since.IsZero() || logs.filter.Until.IsZero() {
		t.Fatalf("times not applied: %+v", logs.filter)
	}
	if strings.ContainsAny(logs.sinceText, "TZ") || strings.ContainsAny(logs.untilText, "TZ") {
		t.Fatalf("panel text not normalized: since=%q until=%q", logs.sinceText, logs.untilText)
	}
	logs.cancelPanel()
	if logs.filter.Source != query.LogSourceAll || !logs.filter.AllRuns || logs.sinceText != "" {
		t.Fatalf("cancel did not restore snapshot: %+v since=%q", logs.filter, logs.sinceText)
	}
}

func TestLogFilterPanelAcceptsLocalTimestamp(t *testing.T) {
	logs := newLogsState()
	logs.openPanel()
	logs.sinceText = "2026-12-26 10:00:00"
	logs.untilText = "2026-12-26 11:00:00"
	if !logs.applyPanel() {
		t.Fatalf("local timestamps rejected: %s", logs.panelError)
	}
	if logs.filter.Since.IsZero() || logs.filter.Until.IsZero() {
		t.Fatalf("local timestamps not applied: %+v", logs.filter)
	}
	if logs.sinceText != "2026-12-26 10:00:00" || logs.untilText != "2026-12-26 11:00:00" {
		t.Fatalf("panel text drifted: since=%q until=%q", logs.sinceText, logs.untilText)
	}
}

func TestLogFilterQuickClear(t *testing.T) {
	logs := newLogsState()
	logs.filter.Query = "token"
	logs.filter.Target = "api.example.com"
	logs.clearFilters()
	if logs.filter.Source != query.LogSourceAll ||
		logs.filter.Query != "" || logs.filter.Target != "" {
		t.Fatalf("clearFilters left state: %+v", logs.filter)
	}
}

func logsTestApp(t *testing.T) (*App, *fakeService) {
	t.Helper()
	svc := &fakeService{}
	app := newTestApp(t, svc)
	app.screen = screenDetail
	app.detail = newDetailState("example.com")
	app.detail.section = "logs"
	app.detail.logs.allGen = 1
	app.detail.logs.filter = query.LogQuery{Source: query.LogSourceAll}
	app.detail.logs.allLoad = loadState[query.LogsView]{status: loadLoading, gen: 1}
	return app, svc
}

func TestLogsLoadedPagingAndStaleGeneration(t *testing.T) {
	app, _ := logsTestApp(t)
	next := int64(10)
	_, _ = app.Update(allLogsLoadedMsg{
		gen: 1, domain: "example.com",
		view: query.LogsView{
			Events: []query.LogEvent{
				{ID: 12, TS: "2026-12-26T10:00:00.3242Z", Source: "server", Host: "a", Event: "one"},
				{ID: 11, TS: "2026-12-26T09:55:00Z", Source: "agent", Host: "b", Event: "two"},
			},
			NextCursor: &next,
		},
		at: time.Now(),
	})
	logs := &app.detail.logs
	if len(logs.allRows) != 2 || !logs.allHasMore || logs.allNextCursor != 10 {
		t.Fatalf("first page state rows=%d more=%v cursor=%d", len(logs.allRows), logs.allHasMore, logs.allNextCursor)
	}
	rows := []tableRow{logEntryRow(logs.allRows[0])}
	if !strings.Contains(rows[0]["Source"], "server") {
		t.Fatalf("source cell = %q", rows[0]["Source"])
	}
	if timeCell := rows[0]["Time"]; strings.ContainsAny(timeCell, "TZ") || strings.Contains(timeCell, ".") {
		t.Fatalf("log time not in standard display format: %q", timeCell)
	}
	_, _ = app.Update(allLogsLoadedMsg{
		gen: 1, domain: "example.com", appendPage: true,
		view: query.LogsView{Events: []query.LogEvent{
			{ID: 10, TS: "2026-12-26T09:50:00Z", Source: "server", Host: "c", Event: "three"},
		}},
		at: time.Now(),
	})
	if len(logs.allRows) != 3 || logs.allHasMore || logs.allNextCursor != 0 || logs.paging {
		t.Fatalf("append state rows=%d more=%v cursor=%d paging=%v",
			len(logs.allRows), logs.allHasMore, logs.allNextCursor, logs.paging)
	}
	_, _ = app.Update(allLogsLoadedMsg{
		gen: 99, domain: "example.com",
		view: query.LogsView{Events: []query.LogEvent{{ID: 1, Event: "stale"}}},
		at:   time.Now(),
	})
	if len(logs.allRows) != 3 || logs.allRows[0].Event != "one" {
		t.Fatal("stale generation reply overwrote logs")
	}
}

func TestLogsPanelApplyAndQueryInput(t *testing.T) {
	app, svc := logsTestApp(t)
	app.overlay = overlayFilterPanel
	app.detail.logs.openPanel()
	app.detail.logs.panelField = logPanelSource
	_, _ = app.Update(textKey("l"))
	if app.detail.logs.filter.Source != query.LogSourceServer {
		t.Fatalf("source after cycle = %q", app.detail.logs.filter.Source)
	}
	_, cmd := app.Update(textKey("a"))
	if app.overlay != overlayNone || cmd == nil {
		t.Fatalf("apply overlay=%v cmd=%v", app.overlay, cmd)
	}
	var logsMsg allLogsLoadedMsg
	foundLogs := false
	for _, msg := range runCmd(cmd) {
		if typed, ok := msg.(allLogsLoadedMsg); ok {
			logsMsg = typed
			foundLogs = true
		}
	}
	if !foundLogs {
		t.Fatalf("apply command messages missing logs load: %#v", logsMsg)
	}
	if svc.lastLog.Source != query.LogSourceServer {
		t.Fatalf("service saw source %q", svc.lastLog.Source)
	}

	app.detail.logs.searchEditing = true
	app.detail.logs.searchInput = "needle"
	_, cmd = app.Update(specialKey(tea.KeyEnter))
	if app.detail.logs.searchEditing || app.detail.logs.filter.Query != "needle" || cmd == nil {
		t.Fatalf("search apply editing=%v query=%q cmd=%v",
			app.detail.logs.searchEditing, app.detail.logs.filter.Query, cmd)
	}
}
