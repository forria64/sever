package tui

import (
	"strings"
	"testing"
)

func TestRecordCardContinuationLinkHitStartsAtValueColumn(t *testing.T) {
	app := newTestApp(t, &fakeService{})
	app.width = 90
	app.height = 20
	work := app.layout()
	app.detail.recordRow = tableRow{
		"URL": "https://example.com/" + strings.Repeat("path/", 12),
	}
	fields, lines, keyWidth := app.recordGeometry(app.width)
	if len(lines) < 2 {
		t.Fatalf("record card did not wrap long URL: %d lines", len(lines))
	}
	cardW := cardWidth(app.width)
	cardH := cardHeight(work)
	_, hits := app.renderRecordCard(cardW, cardH, work.Body.Y, 0, keyWidth)
	if len(hits) < 2 {
		t.Fatalf("wrapped URL link hits = %d, want at least 2", len(hits))
	}
	wantX := 6 + recordKeyWidth(fields)
	for _, hit := range hits {
		if hit.X != wantX {
			t.Fatalf("link hit X = %d, want %d on every wrapped line", hit.X, wantX)
		}
	}
}
