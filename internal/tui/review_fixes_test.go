package tui

import (
	"context"
	"strings"
	"testing"

	"github.com/forria64/sever/internal/query"
)

func TestTruncateDisplayKeepsStyledOutputWithinWidth(t *testing.T) {
	app := newTestApp(t, &fakeService{})
	styled := app.theme.bold(app.theme.Accent, "https://example.com/very/long/path") +
		app.theme.render(app.theme.Muted, " trailing text")
	for _, width := range []int{12, 20, 40} {
		truncated := truncateDisplay(styled, width)
		if got := displayWidth(truncated); got > width {
			t.Fatalf("width %d: styled truncation width = %d (%q)", width, got, truncated)
		}
		if !strings.Contains(sanitizeText(truncated), "...") {
			t.Fatalf("width %d: missing ellipsis in %q", width, sanitizeText(truncated))
		}
	}
}

func TestViewDoesNotMutateRenderState(t *testing.T) {
	app := newTestApp(t, &fakeService{})
	app.alerts = []alert{{level: alertWarning, text: "keep"}}
	_ = app.View()
	if len(app.alerts) != 1 || app.alerts[0].text != "keep" {
		t.Fatalf("View mutated alerts: %+v", app.alerts)
	}

	app.screen = screenDetail
	app.detail = newDetailState("example.com")
	app.detail.section = "summary"
	app.detail.summaryView = loadState[query.SummaryView]{
		status: loadLoaded, hasData: true,
		data: query.SummaryView{
			Domain: "example.com",
			Scope:  []query.ScopeEntry{{Entry: strings.Repeat("segment ", 40), Kind: "wildcard", Mode: "include"}},
		},
	}
	app.detail.summaryY = 999
	app.renderSummaryViewBody(app.layout(), nil)
	if app.detail.summaryY != 999 {
		t.Fatalf("renderSummaryViewBody mutated summaryY to %d", app.detail.summaryY)
	}
}

func TestOpenLinkCommandRejectsUnsafeURL(t *testing.T) {
	called := false
	cmd := openLinkCmd(func(context.Context, string) error {
		called = true
		return nil
	}, "javascript:alert(1)")
	if cmd != nil || called {
		t.Fatalf("unsafe link command = %v called=%v", cmd, called)
	}
}

func TestQuitCancelsProgramContext(t *testing.T) {
	app := newTestApp(t, &fakeService{})
	ctx := app.readContext()
	cmd := app.quit()
	if cmd == nil {
		t.Fatal("quit returned no command")
	}
	if ctx.Err() == nil {
		t.Fatal("quit did not cancel the program context")
	}
}

func TestLogsFooterAndHelpDocumentFilterAndMouse(t *testing.T) {
	app := loadedDetailApp(t)
	app.detail.section = "logs"
	footer := sanitizeText(app.renderFooter(140))
	if !strings.Contains(footer, "f filter") || !strings.Contains(footer, "tab section") {
		t.Fatalf("logs footer missing filter/tab hints: %q", footer)
	}
	help := sanitizeText(strings.Join(app.renderHelpBody(40, 120), "\n"))
	if !strings.Contains(help, "mouse:") {
		t.Fatalf("help missing mouse note: %q", help)
	}
}

func TestDetailGenerationsStayMonotonic(t *testing.T) {
	app := newTestApp(t, &fakeService{})
	_ = app.openDetail("example.com")
	first := app.detail.metaGen
	_ = app.openDetail("other.example.com")
	second := app.detail.metaGen
	if second <= first || second == 1 {
		t.Fatalf("detail meta generations reset: first=%d second=%d", first, second)
	}
}
