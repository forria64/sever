package tui

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/forria64/sever/internal/jobs"
)

func TestHostsAndIPsSearchUsesCommonOverlay(t *testing.T) {
	for _, section := range []string{"hosts", "ips"} {
		t.Run(section, func(t *testing.T) {
			app := newTestApp(t, &fakeService{})
			app.screen = screenDetail
			app.detail = newDetailState("example.com")
			app.detail.section = section
			app.detail.syncTab()
			_, _ = app.Update(textKey("/"))
			editing := app.detail.hosts.searchEditing
			if section == "ips" {
				editing = app.detail.ips.searchEditing
			}
			if !editing {
				t.Fatal("search input did not open")
			}
			for _, r := range "api" {
				_, _ = app.Update(tea.KeyPressMsg{Code: r, Text: string(r)})
			}
			content, _ := app.renderFrame()
			plain := sanitizeText(content)
			if !strings.Contains(plain, "Search "+section) || !strings.Contains(plain, "Search: api_") {
				t.Fatalf("%s search overlay missing:\n%s", section, plain)
			}
			_, cmd := app.Update(specialKey(tea.KeyEnter))
			if cmd == nil {
				t.Fatal("search apply produced no load command")
			}
			content, _ = app.renderFrame()
			plain = sanitizeText(content)
			if !strings.Contains(plain, "WARNING: showing filtered "+section+" for: api") ||
				!strings.Contains(plain, "x reset search") {
				t.Fatalf("%s filtered warning/reset hint missing:\n%s", section, plain)
			}
			_, _ = app.Update(textKey("x"))
			query := app.detail.hosts.search
			if section == "ips" {
				query = app.detail.ips.search
			}
			if query != "" {
				t.Fatalf("%s reset search failed: %q", section, query)
			}
		})
	}
}

func TestTargetsSearchUsesCommonOverlay(t *testing.T) {
	app := newTestApp(t, &fakeService{})
	app.targets.load = loadState[[]TargetRow]{
		status: loadLoaded, hasData: true,
		data: []TargetRow{{Domain: "alpha.example.com"}, {Domain: "beta.example.com"}},
	}
	_, _ = app.Update(textKey("/"))
	if !app.targets.filterEditing {
		t.Fatal("target search input did not open")
	}
	for _, r := range "beta" {
		_, _ = app.Update(tea.KeyPressMsg{Code: r, Text: string(r)})
	}
	content, _ := app.renderFrame()
	if !strings.Contains(sanitizeText(content), "Search targets") ||
		!strings.Contains(sanitizeText(content), "Search: beta_") {
		t.Fatalf("target search overlay missing:\n%s", sanitizeText(content))
	}
	_, cmd := app.Update(specialKey(tea.KeyEnter))
	if app.targets.filter != "beta" || app.targets.filterEditing || cmd != nil {
		t.Fatalf("target search apply = %q editing=%v cmd=%v",
			app.targets.filter, app.targets.filterEditing, cmd)
	}
	if rows := app.targets.visibleRows(); len(rows) != 1 || rows[0].Domain != "beta.example.com" {
		t.Fatalf("filtered target rows = %+v", rows)
	}
	content, _ = app.renderFrame()
	plain := sanitizeText(content)
	if !strings.Contains(plain, "WARNING: showing filtered targets for: beta") ||
		!strings.Contains(plain, "x reset search") {
		t.Fatalf("filtered warning/reset hint missing:\n%s", plain)
	}
	_, _ = app.Update(textKey("x"))
	if app.targets.filter != "" || len(app.targets.visibleRows()) != 2 {
		t.Fatalf("x did not clear target search: filter=%q rows=%d",
			app.targets.filter, len(app.targets.visibleRows()))
	}
}

func TestTargetsAndDetailUpdateFlow(t *testing.T) {
	svc := &fakeService{}
	app := newTestApp(t, svc)
	app.targets.gen = 1
	_, _ = app.Update(targetsLoadedMsg{
		gen: 1,
		rows: []TargetRow{
			{Domain: "example.com", State: "running"},
			{Domain: "b.example.com", State: "completed"},
		},
		at: time.Now(),
	})
	if app.targets.load.status != loadLoaded || !app.targets.load.hasData {
		t.Fatalf("targets load state = %+v", app.targets.load)
	}
	_, _ = app.Update(specialKey(tea.KeyDown))
	if app.targets.cursor != 1 {
		t.Fatalf("cursor = %d, want 1", app.targets.cursor)
	}
	_, _ = app.Update(specialKey(tea.KeyUp))
	if app.targets.cursor != 0 {
		t.Fatalf("cursor after up = %d", app.targets.cursor)
	}
	_, cmd := app.Update(specialKey(tea.KeyEnter))
	if app.screen != screenDetail || app.detail.domain != "example.com" {
		t.Fatalf("screen=%v domain=%q", app.screen, app.detail.domain)
	}
	if cmd == nil {
		t.Fatal("opening detail must issue load commands")
	}
	gen := app.detail.metaGen
	_, _ = app.Update(statusLoadedMsg{
		domain: "example.com", gen: gen,
		status: jobs.Status{Domain: "example.com", State: "running", Stage: "discovery"},
		at:     time.Now(),
	})
	if app.detail.status.status != loadLoaded || app.detail.status.data.State != "running" {
		t.Fatalf("detail meta state status=%v data=%+v",
			app.detail.status.status, app.detail.status.data)
	}
	_, _ = app.Update(statusLoadedMsg{
		domain: "example.com", gen: gen - 1,
		status: jobs.Status{Domain: "stale.example", State: "error"}, at: time.Now(),
	})
	if app.detail.status.data.Domain != "example.com" {
		t.Fatalf("stale generation overwrote status: %+v", app.detail.status.data)
	}
}

func TestTargetsErrorKeepsStaleData(t *testing.T) {
	app := newTestApp(t, &fakeService{})
	app.targets.gen = 1
	_, _ = app.Update(targetsLoadedMsg{
		gen: 1, rows: []TargetRow{{Domain: "example.com", State: "completed"}}, at: time.Now(),
	})
	app.targets.gen = 2
	beginLoad(&app.targets.load, 2)
	_, _ = app.Update(targetsLoadedMsg{gen: 2, err: errors.New("database locked"), at: time.Now()})
	if app.targets.load.status != loadError || !app.targets.load.stale {
		t.Fatalf("load state = %+v", app.targets.load)
	}
	if rows := app.targets.visibleRows(); len(rows) != 1 || rows[0].Domain != "example.com" {
		t.Fatalf("stale rows lost: %+v", rows)
	}
}

func TestResizeAndOverlayUnwind(t *testing.T) {
	app := newTestApp(t, &fakeService{})
	app.targets.gen = 1
	rows := make([]TargetRow, 12)
	for i := range rows {
		rows[i] = TargetRow{Domain: "t" + intText(i) + ".example.com", State: "completed"}
	}
	_, _ = app.Update(targetsLoadedMsg{gen: 1, rows: rows, at: time.Now()})
	_, _ = app.Update(specialKey(tea.KeyEnd))
	if app.targets.cursor != len(rows)-1 {
		t.Fatalf("end cursor = %d", app.targets.cursor)
	}
	_, _ = app.Update(tea.WindowSizeMsg{Width: 70, Height: 16})
	if app.width != 70 || app.height != 16 {
		t.Fatalf("size = %dx%d", app.width, app.height)
	}
	if app.targets.cursor >= len(rows) || app.targets.offset < 0 {
		t.Fatalf("cursor/offset not clamped: %d/%d", app.targets.cursor, app.targets.offset)
	}
	_, _ = app.Update(textKey("?"))
	if app.overlay != overlayHelp {
		t.Fatalf("help overlay = %v", app.overlay)
	}
	_, _ = app.Update(specialKey(tea.KeyEsc))
	if app.overlay != overlayNone {
		t.Fatalf("help overlay did not close: %v", app.overlay)
	}
}

func TestFourTabNavigationAndLogSearch(t *testing.T) {
	svc := &fakeService{}
	app := newTestApp(t, svc)
	app.screen = screenDetail
	app.detail = newDetailState("example.com")
	_, _ = app.Update(textKey("a"))
	if app.overlay != overlayNone || app.detail.section != "summary" {
		t.Fatalf("old picker key must do nothing: overlay=%v section=%q",
			app.overlay, app.detail.section)
	}
	for _, want := range []string{"hosts", "ips", "logs", "summary"} {
		_, _ = app.Update(specialKey(tea.KeyTab))
		if app.detail.section != want {
			t.Fatalf("tab section = %q, want %q", app.detail.section, want)
		}
	}
	for i := 0; i < 3; i++ {
		_, _ = app.Update(specialKey(tea.KeyTab))
	}
	if app.detail.section != "logs" {
		t.Fatalf("section = %q, want logs", app.detail.section)
	}
	_, _ = app.Update(textKey("/"))
	if !app.detail.logs.searchEditing {
		t.Fatal("log search input did not open")
	}
	for _, r := range "token" {
		_, _ = app.Update(tea.KeyPressMsg{Code: r, Text: string(r)})
	}
	_, cmd := app.Update(specialKey(tea.KeyEnter))
	if app.detail.logs.filter.Query != "token" || app.detail.logs.searchEditing || cmd == nil {
		t.Fatalf("log search apply = %q editing=%v cmd=%v",
			app.detail.logs.filter.Query, app.detail.logs.searchEditing, cmd)
	}
}

func TestOpenLinkCommandsUseInjectedOpener(t *testing.T) {
	var opened string
	app := newTestApp(t, &fakeService{})
	app.open = func(_ context.Context, url string) error {
		opened = url
		return nil
	}
	_, cmd := app.Update(linkClickedMsg{url: "https://example.com/page"})
	if cmd == nil {
		t.Fatal("link click produced no command")
	}
	_ = cmd()
	if opened != "https://example.com/page" {
		t.Fatalf("opened = %q", opened)
	}
	if strings.Contains(opened, "\x1b") {
		t.Fatal("opener received control bytes")
	}
	app.open = func(context.Context, string) error { return errors.New("no browser") }
	_, cmd = app.Update(linkClickedMsg{url: "https://example.com/page"})
	msg := cmd()
	if _, ok := msg.(openErrorMsg); !ok {
		t.Fatalf("open error msg type = %T", msg)
	}
	_, _ = app.Update(msg)
	if app.toast == "" {
		t.Fatal("open error did not produce a toast")
	}
}
