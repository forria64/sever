package tui

import (
	"context"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/forria64/sever/internal/query"
)

func TestPlainModeFrameEmitsNoEscapeBytes(t *testing.T) {
	t.Setenv("NO_COLOR", "1")
	app := loadedDetailApp(t)
	app.detail.section = "logs"
	app.detail.logs.allGen = 1
	app.Update(allLogsLoadedMsg{
		domain: "example.com", gen: 1,
		view: query.LogsView{Events: []query.LogEvent{{
			ID: 1, TS: "2026-12-27T00:25:10Z", Source: "server",
			Host: "https://example.com/leak", Event: "probe", Detail: "ok",
		}}},
		at: time.Now(),
	})
	content, _ := app.renderFrame()
	if strings.Contains(content, "\x1b") {
		t.Fatalf("plain-mode frame emitted escape bytes: %q", content)
	}
	view := app.View()
	if view.WindowTitle != "" {
		t.Fatalf("plain-mode view set window title %q", view.WindowTitle)
	}
	if view.AltScreen || view.MouseMode != tea.MouseModeNone || view.OnMouse != nil {
		t.Fatalf("plain-mode view enabled interactive terminal features: %+v", view)
	}
}

func TestDetailRefreshAndSummaryEndKeys(t *testing.T) {
	app := loadedDetailApp(t)
	app.detail.section = "hosts"
	h := &app.detail.hosts
	h.detailOpen = true
	h.selectedHost = "api.example.com"
	h.detailGen = 1
	h.detailLoad = loadState[query.HostDetail]{
		status: loadLoaded, hasData: true, gen: 1,
		data: query.HostDetail{Groups: []query.GroupView{{
			Key: "identity", Name: "Identity", Total: 1,
			Rows: []query.RowView{{Values: map[string]string{"Host": "api.example.com"}}},
		}}},
	}
	_, cmd := app.Update(textKey("r"))
	if cmd == nil || h.detailLoad.status != loadLoading {
		t.Fatalf("detail refresh key did not reload: cmd=%v status=%v", cmd, h.detailLoad.status)
	}

	app.detail.section = "summary"
	scope := make([]query.ScopeEntry, 40)
	for i := range scope {
		scope[i] = query.ScopeEntry{Entry: strings.Repeat("segment ", 3), Kind: "wildcard", Mode: "include"}
	}
	app.detail.summaryView = loadState[query.SummaryView]{
		status: loadLoaded, hasData: true,
		data: query.SummaryView{Domain: "example.com", Scope: scope},
	}
	_, cmd = app.Update(specialKey(tea.KeyEnd))
	if cmd != nil {
		t.Fatalf("summary End returned command %v", cmd)
	}
	if app.detail.summaryY <= 0 {
		t.Fatalf("summary End did not scroll: %d", app.detail.summaryY)
	}
}

func TestDetailGroupSelectionAndPaging(t *testing.T) {
	svc := &fakeService{}
	app := newTestApp(t, svc)
	app.screen = screenDetail
	app.detail = newDetailState("example.com")
	app.detail.section = "hosts"
	h := &app.detail.hosts
	h.detailOpen = true
	h.selectedHost = "api.example.com"
	h.detailGroupKeys = []string{"identity", "endpoints"}
	app.detail.hosts.detailGen = 1
	two := 2
	h.detailLoad = loadState[query.HostDetail]{
		status: loadLoaded, hasData: true, gen: 1,
		data: query.HostDetail{Groups: []query.GroupView{{
			Key: "endpoints", Name: "Endpoints", Total: 5, Skipped: 3, Truncated: true,
			NextCursor: &two,
			Rows: []query.RowView{
				{Values: map[string]string{"Endpoint": "/a"}},
				{Values: map[string]string{"Endpoint": "/b"}},
			},
		}}},
	}
	_, cmd := app.Update(textKey("]"))
	if cmd == nil || h.detailGroup != "identity" || h.detailPage != 0 {
		t.Fatalf("group step state group=%q page=%d cmd=%v", h.detailGroup, h.detailPage, cmd)
	}
	_ = runCmd(cmd)
	if svc.detailOpts.Group != "identity" {
		t.Fatalf("group step service opts = %+v", svc.detailOpts)
	}

	h.detailGroup = "endpoints"
	h.detailPage = 0
	h.detailPageSize = 2
	h.detailLoad = loadState[query.HostDetail]{
		status: loadLoaded, hasData: true, gen: h.detailGen,
		data: query.HostDetail{Groups: []query.GroupView{{
			Key: "endpoints", Name: "Endpoints", Total: 5, Skipped: 3, Truncated: true,
			NextCursor: &two,
			Rows: []query.RowView{
				{Values: map[string]string{"Endpoint": "/a"}},
				{Values: map[string]string{"Endpoint": "/b"}},
			},
		}}},
	}
	_, cmd = app.Update(textKey("n"))
	if cmd == nil || h.detailPage != 2 {
		t.Fatalf("next page state page=%d cmd=%v", h.detailPage, cmd)
	}
	_ = runCmd(cmd)
	if svc.detailOpts.Group != "endpoints" || svc.detailOpts.Cursor != 2 {
		t.Fatalf("next page service opts = %+v", svc.detailOpts)
	}
	h.detailLoad = loadState[query.HostDetail]{
		status: loadLoaded, hasData: true, gen: h.detailGen,
		data: query.HostDetail{Groups: []query.GroupView{{
			Key: "endpoints", Name: "Endpoints", Total: 5, Skipped: 0,
			Rows: []query.RowView{{
				Values: map[string]string{"Endpoint": "/c"},
			}},
		}}},
	}
	_, cmd = app.Update(textKey("p"))
	if cmd == nil || h.detailPage != 0 {
		t.Fatalf("previous page state page=%d cmd=%v", h.detailPage, cmd)
	}
}

func TestDetailRowsNormalizeTimestampsWithoutDeltaMarker(t *testing.T) {
	theme := testTheme(true)
	theme.plain = true
	row := query.RowView{
		Delta: query.DeltaNew,
		Values: map[string]string{
			"Checked": "2026-12-27T00:25:10.3242Z",
			"Host":    "api.example.com",
		},
	}
	lines := detailRowLines(theme, &row, false, 80, 0)
	joined := ""
	for _, line := range lines {
		joined += sanitizeText(line.styled) + "\n"
	}
	if !strings.HasPrefix(joined, "  Checked=") {
		t.Fatalf("unselected detail row prefix = %q", joined)
	}
	normalizedTimestamp := formatTimestampString("2026-12-27T00:25:10.3242Z")
	if strings.Contains(joined, "T00:25") || !strings.Contains(joined, normalizedTimestamp) {
		t.Fatalf("detail row timestamp not normalized: %q", joined)
	}
	selected := detailRowLines(theme, &row, true, 80, 0)
	selectedJoined := ""
	for _, line := range selected {
		selectedJoined += sanitizeText(line.styled) + "\n"
	}
	if !strings.HasPrefix(selectedJoined, "> Checked=") {
		t.Fatalf("selected detail row prefix = %q", selectedJoined)
	}
}

func TestDetailTruncationNoticeIsRendered(t *testing.T) {
	svc := &fakeService{}
	app := newTestApp(t, svc)
	app.screen = screenDetail
	app.detail = newDetailState("example.com")
	app.detail.section = "hosts"
	h := &app.detail.hosts
	h.detailOpen = true
	h.selectedHost = "api.example.com"
	h.detailGen = 1
	h.detailLoad = loadState[query.HostDetail]{
		status: loadLoaded, hasData: true, gen: 1,
		data: query.HostDetail{
			Truncated: true,
			Groups: []query.GroupView{{
				Key: "endpoints", Name: "Endpoints", Total: 5, Skipped: 3, Truncated: true,
				Rows: []query.RowView{{Values: map[string]string{"Endpoint": "/a"}}},
			}},
		},
	}
	content, _ := app.renderFrame()
	if !strings.Contains(sanitizeText(content), "truncated") {
		t.Fatalf("truncation notice missing from detail card:\n%s", content)
	}
}

func TestLogsTableOmitsDetailFieldsAndWarnsOnDroppedColumns(t *testing.T) {
	app := loadedDetailApp(t)
	app.detail.section = "logs"
	app.detail.logs.allGen = 1
	app.Update(allLogsLoadedMsg{
		domain: "example.com", gen: 1,
		view: query.LogsView{Events: []query.LogEvent{{
			ID: 1, TS: "2026-12-27T00:25:10Z", Source: "agent", RunID: 7,
			Host: strings.Repeat("a", 60) + ".example.com", Event: "probe",
			Scope: "in-scope", Detail: "observed detail", Refs: []query.LogRef{{Kind: "url", Value: "https://api.example.com/"}},
		}}},
		at: time.Now(),
	})
	app.width = 220
	wide, _ := app.renderFrame()
	for _, column := range []string{"Observed", "Refs", "Run"} {
		if strings.Contains(sanitizeText(wide), column) {
			t.Fatalf("logs table must not show detail field %q:\n%s", column, sanitizeText(wide))
		}
	}
	app.width = 90
	narrow, _ := app.renderFrame()
	if !strings.Contains(sanitizeText(narrow), "columns hidden") {
		t.Fatalf("narrow logs table missing hidden-column warning:\n%s", sanitizeText(narrow))
	}
	app.width = 220
	app.Update(specialKey(tea.KeyEnter))
	if !app.detail.recordOpen {
		t.Fatal("enter did not open the log record card")
	}
	detail, _ := app.renderFrame()
	for _, field := range []string{"Observed", "Refs", "Run", "observed detail"} {
		if !strings.Contains(sanitizeText(detail), field) {
			t.Fatalf("log record detail missing %q:\n%s", field, sanitizeText(detail))
		}
	}
}

func TestSummaryOmitsRunCountsAndDeltaCountsAndRunPickerLoads(t *testing.T) {
	app := loadedDetailApp(t)
	lines := app.summaryViewLines(query.SummaryView{
		Domain: "example.com",
		Run: &query.RunView{
			ID: 7, State: "completed", Stage: "surface",
			StartedAt: "2026-12-27T00:25:10Z",
		},
		Counts:      query.EvidenceCounts{Hosts: 3, IPs: 2, URLs: 9},
		DeltaCounts: []query.DeltaKindCount{{Kind: "host", Count: 4}},
	}, 120)
	joined := strings.Join(lines, "\n")
	for _, omitted := range []string{"Latest run", "Evidence counts", "Delta counts"} {
		if strings.Contains(joined, omitted) {
			t.Fatalf("summary must not render %q: %q", omitted, joined)
		}
	}
	if strings.Contains(joined, "Source health") {
		t.Fatalf("summary must not render source health: %q", joined)
	}
	svc := &fakeService{runs: []query.Run{{ID: 7}, {ID: 6}}}
	app = newTestApp(t, svc)
	app.screen = screenDetail
	app.detail = newDetailState("example.com")
	app.detail.logs.runsGen = 7
	msgs := runCmd(loadRunsCmd(context.Background(), svc, "example.com", app.detail.logs.runsGen))
	if len(msgs) != 1 {
		t.Fatalf("runs load messages = %d", len(msgs))
	}
	app.Update(msgs[0])
	if len(app.detail.logs.runs) != 2 {
		t.Fatalf("run picker rows = %+v", app.detail.logs.runs)
	}
}
