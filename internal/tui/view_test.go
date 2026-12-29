package tui

import (
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/forria64/sever/internal/jobs"
	"github.com/forria64/sever/internal/query"
)

func loadedDetailApp(t *testing.T) *App {
	t.Helper()
	app := newTestApp(t, &fakeService{})
	app.screen = screenDetail
	app.detail = newDetailState("example.com")
	app.detail.status = loadState[jobs.Status]{
		status: loadLoaded, data: jobs.Status{Domain: "example.com", State: "running", Stage: "discovery"},
		hasData: true, gen: 1,
	}
	return app
}

func linkHits(hits []hitRegion) []hitRegion {
	out := make([]hitRegion, 0, len(hits))
	for _, hit := range hits {
		if hit.Action == hitLink {
			out = append(out, hit)
		}
	}
	return out
}

func TestTopBarAndDividerRenderExactly(t *testing.T) {
	app := newTestApp(t, &fakeService{})
	stamp := time.Date(2026, 12, 27, 0, 25, 10, 0, time.Local)
	app.targets.load.at = stamp
	content, hits := app.renderFrame()
	lines := strings.Split(content, "\n")
	want := "SEVER v11.0.0  |  DATA LAST UPDATED: " + stamp.Format(displayTimeLayout)
	if sanitizeText(lines[0]) != want {
		t.Fatalf("top bar = %q, want %q", sanitizeText(lines[0]), want)
	}
	if sanitizeText(lines[1]) != strings.Repeat("·", 90) {
		t.Fatalf("divider = %q", sanitizeText(lines[1]))
	}
	_, _ = app.Update(tea.WindowSizeMsg{Width: 100, Height: 24})
	content, _ = app.renderFrame()
	if lines := strings.Split(content, "\n"); sanitizeText(lines[1]) != strings.Repeat("·", 100) {
		t.Fatalf("resized divider = %q", sanitizeText(lines[1]))
	}
	_ = hits
}

func TestTopBarTruncatesLongTarget(t *testing.T) {
	app := newTestApp(t, &fakeService{})
	app.screen = screenDetail
	app.detail = newDetailState(strings.Repeat("a", 60) + ".example.com")
	app.detail.status = loadState[jobs.Status]{
		status: loadLoaded, data: jobs.Status{Domain: app.detail.domain, RunID: 1, State: "completed", Stage: "surface"},
		hasData: true, gen: 1,
	}
	content, _ := app.renderFrame()
	line := strings.Split(content, "\n")[0]
	plain := sanitizeText(line)
	if displayWidth(line) > 90 {
		t.Fatalf("top bar width = %d: %q", displayWidth(line), line)
	}
	if strings.Contains(plain, "example.com") || strings.Contains(plain, "refresh") ||
		!strings.Contains(plain, "DATA LAST UPDATED:") {
		t.Fatalf("top bar carries wrong pieces: %q", plain)
	}
	detail := sanitizeText(strings.Split(content, "\n")[2])
	if !strings.Contains(detail, "example.com") {
		t.Fatalf("detail status row missing domain prefix: %q", detail)
	}
	if !strings.Contains(detail, "completed") {
		t.Fatalf("detail status row missing state: %q", detail)
	}
	if displayWidth(strings.Split(content, "\n")[2]) > 90 {
		t.Fatalf("detail header overflows terminal width: %q", detail)
	}
}

func TestDisplayedTimestampsAreStandard(t *testing.T) {
	app := loadedDetailApp(t)
	app.detail.section = "logs"
	logs := &app.detail.logs
	logs.allGen = 1
	app.Update(allLogsLoadedMsg{
		domain: "example.com", gen: 1,
		view: query.LogsView{Events: []query.LogEvent{{
			TS: "2026-12-27T00:25:10.3242Z", Host: "token.example.com",
		}}},
		at: time.Now(),
	})
	app.detail.status.data.StartedAt = "2026-12-27T00:25:10.3242Z"
	content, _ := app.renderFrame()
	if strings.Contains(content, "3242Z") || strings.Contains(content, "T00:25") {
		t.Fatalf("raw wire timestamp leaked into view:\n%s", content)
	}
	if !strings.Contains(content, formatTimestampString("2026-12-27T00:25:10.3242Z")) {
		t.Fatalf("standard timestamp missing from view:\n%s", content)
	}
}

func TestToastMovesToFooterAndClearsOnKey(t *testing.T) {
	app := newTestApp(t, &fakeService{})
	app.toast = "boom"
	content, _ := app.renderFrame()
	lines := strings.Split(content, "\n")
	if strings.Contains(lines[0], "boom") {
		t.Fatalf("toast stayed in top bar: %q", lines[0])
	}
	if !strings.Contains(lines[len(lines)-1], "ERROR: boom") {
		t.Fatalf("toast missing from alert row: %q", lines[len(lines)-1])
	}
	if strings.Contains(lines[len(lines)-2], "ERROR: boom") {
		t.Fatalf("toast replaced the command hint row: %q", lines[len(lines)-2])
	}
	_, _ = app.Update(textKey("j"))
	if app.toast != "" {
		t.Fatalf("toast did not clear on key press: %q", app.toast)
	}
	content, _ = app.renderFrame()
	if strings.Contains(content, "ERROR: boom") {
		t.Fatalf("cleared toast still rendered:\n%s", content)
	}
}

func TestDetailTabsHaveDivider(t *testing.T) {
	app := loadedDetailApp(t)
	content, _ := app.renderFrame()
	lines := strings.Split(content, "\n")
	dotted := strings.Repeat("·", 90)
	if !strings.Contains(lines[1], dotted) || !strings.Contains(lines[3], dotted) ||
		!strings.Contains(lines[5], dotted) {
		t.Fatalf("detail dividers = %q / %q / %q", lines[1], lines[3], lines[5])
	}
	if !strings.Contains(lines[2], "example.com") {
		t.Fatalf("detail row missing above tabs: %q", lines[2])
	}
	if lines[4] == "" || strings.Contains(lines[4], "example.com") {
		t.Fatalf("detail tabs line missing: %q", lines[4])
	}
}

func TestFixedSizeThemedViewEmitsANSIAndShowsStatus(t *testing.T) {
	app := loadedDetailApp(t)
	// The logs view supplies the link evidence this test asserts on.
	app.detail.section = "logs"
	logs := &app.detail.logs
	logs.allGen = 1
	app.Update(allLogsLoadedMsg{
		domain: "example.com", gen: 1,
		view: query.LogsView{Events: []query.LogEvent{{
			Host: "https://example.com/leak", Detail: "leaked",
		}}},
		at: time.Now(),
	})
	content, hits := app.renderFrame()
	links := linkHits(hits)
	if !strings.Contains(content, "example.com") || !strings.Contains(content, "running") {
		t.Fatalf("view missing header facts:\n%s", content)
	}
	if !strings.Contains(content, "\x1b") {
		t.Fatalf("themed view emitted no ANSI: %q", content)
	}
	if len(links) == 0 {
		t.Fatal("view did not record a link region")
	}
}

func TestViewMouseClickEmitsLinkMessage(t *testing.T) {
	app := loadedDetailApp(t)
	app.detail.section = "logs"
	logs := &app.detail.logs
	logs.allGen = 1
	app.Update(allLogsLoadedMsg{
		domain: "example.com", gen: 1,
		view: query.LogsView{Events: []query.LogEvent{{
			Host: "https://example.com/leak", Detail: "leaked",
		}}},
		at: time.Now(),
	})
	_, hits := app.renderFrame()
	links := linkHits(hits)
	region := links[0]
	view := app.View()
	click := tea.MouseClickMsg(tea.Mouse{X: region.X, Y: region.Y, Button: tea.MouseLeft})
	cmd := view.OnMouse(click)
	if cmd == nil {
		t.Fatal("click on link region produced no command")
	}
	msg := cmd()
	clicked, ok := msg.(linkClickedMsg)
	if !ok || clicked.url != "https://example.com/leak" {
		t.Fatalf("click message = %#v", msg)
	}
	if cmd := view.OnMouse(tea.MouseClickMsg(tea.Mouse{
		X: region.X, Y: region.Y, Button: tea.MouseRight,
	})); cmd != nil {
		t.Fatal("right click must not open a link")
	}
}

func TestRecordViewShowsLinksAndFallbackFields(t *testing.T) {
	app := loadedDetailApp(t)
	app.detail.recordOpen = true
	app.detail.recordRow = tableRow{
		"Kind": "token", "SourceURL": "https://example.com/leak", "Note": "plain",
	}
	content, hits := app.renderFrame()
	links := linkHits(hits)
	if !strings.Contains(content, "SourceURL") || !strings.Contains(content, "plain") {
		t.Fatalf("record view missing fields:\n%s", content)
	}
	if len(links) != 1 || links[0].URL != "https://example.com/leak" {
		t.Fatalf("record links = %+v", links)
	}
}

func TestTooSmallTerminalView(t *testing.T) {
	app := newTestApp(t, &fakeService{})
	app.width = 40
	app.height = 10
	content, _ := app.renderFrame()
	if !strings.Contains(content, "terminal too small") {
		t.Fatalf("min-size view = %q", content)
	}
}

func TestTargetsViewShowsDomainAndStatusWithoutProgressColumns(t *testing.T) {
	app := newTestApp(t, &fakeService{})
	app.targets.gen = 1
	_, _ = app.Update(targetsLoadedMsg{
		gen: 1, rows: []TargetRow{{Domain: "example.com", State: "completed"}},
		at: time.Now(),
	})
	content, _ := app.renderFrame()
	if !strings.Contains(content, "example.com") || !strings.Contains(content, "✓") {
		t.Fatalf("targets view missing facts:\n%s", content)
	}
	if strings.Contains(content, "Progress") || strings.Contains(content, "Stage") {
		t.Fatalf("targets view still has old columns:\n%s", content)
	}
}
