package tui

import (
	"strings"
	"testing"

	"github.com/forria64/sever/internal/query"
)

func TestLogTableRowFormattingSanitizes(t *testing.T) {
	row := logEntryRow(query.LogEvent{
		Host:   "a.example.com\x1b[31m",
		Event:  "probe",
		Detail: "12 hits",
		TS:     "2026-12-27T00:25:10.3242Z",
		Refs:   []query.LogRef{{Kind: "url", Value: "https://example.com/x"}},
	})
	if row["Target"] != "a.example.com" {
		t.Fatalf("sanitized host = %q", row["Target"])
	}
	if row["Observed"] != "12 hits" {
		t.Fatalf("value formatting wrong: %+v", row)
	}
	if strings.ContainsAny(row["Time"], "TZ") || strings.Contains(row["Time"], ".") {
		t.Fatalf("timestamp not normalized: %q", row["Time"])
	}
	if strings.Contains(strings.Join(mapValues(row), ""), "\x1b") {
		t.Fatal("sanitized row still contains ESC")
	}
}

func mapValues(row tableRow) []string {
	out := make([]string, 0, len(row))
	for _, value := range row {
		out = append(out, value)
	}
	return out
}

func TestTargetRowsUseStatusIconsAndNoProgressColumns(t *testing.T) {
	rows := buildTargetRows([]TargetRow{
		{Domain: "a.example.com", State: "running"},
		{Domain: "b.example.com", State: "completed"},
		{Domain: "c.example.com", State: "interrupted"},
		{Domain: "d.example.com", State: "error", Error: "target database unreadable"},
		{Domain: "e.example.com", State: "no_runs"},
	}, "⠋")
	wantIcons := []string{"⠋", "✓", "~", "✗", "·"}
	for i, want := range wantIcons {
		if rows[i]["State"] != want {
			t.Fatalf("row %d icon = %q, want %q", i, rows[i]["State"], want)
		}
	}
	if rows[3]["Started"] != "target database unreadable" {
		t.Fatalf("error row started = %q", rows[3]["Started"])
	}
	columns, _ := columnsForSection("targets", rows, 100)
	if len(columns) != 3 || columns[0].Key != "State" || columns[1].Key != "Domain" || columns[2].Key != "Started" {
		t.Fatalf("targets columns = %+v", columns)
	}
	if !columns[0].Bare || columns[1].Bare || columns[2].Bare {
		t.Fatalf("only the State column must be bare: %+v", columns)
	}
}

func TestTargetsTableHidesStateTitleAndSeparators(t *testing.T) {
	theme := testTheme(true)
	rows := buildTargetRows([]TargetRow{
		{Domain: "a.example.com", State: "completed"},
		{Domain: "b.example.com", State: "running"},
	}, "⠋")
	columns, _ := columnsForSection("targets", rows, 100)
	render := renderTable(theme, "targets", rows, columns, 0, 0, 100, 6, 0)
	header := sanitizeText(render.lines[0])
	if strings.Contains(header, "State") {
		t.Fatalf("state title leaked into header: %q", header)
	}
	if strings.Contains(header, "| Domain") {
		t.Fatalf("separator before Domain title: %q", header)
	}
	if !strings.Contains(header, "| Started") {
		t.Fatalf("remaining titles lost their separator: %q", header)
	}
	rowPlain := sanitizeText(render.lines[2])
	if !strings.Contains(rowPlain, "✓   a.example.com") {
		t.Fatalf("glyph and domain must sit together without a separator: %q", rowPlain)
	}
	if strings.Contains(strings.Split(rowPlain, "a.example.com")[0], "|") {
		t.Fatalf("separator between glyph and domain: %q", rowPlain)
	}
}

func TestColumnsPreferKnownKeysAndDropOnNarrowWidth(t *testing.T) {
	rows := []tableRow{
		{"Hostname": "a.example.com", "State": "running", "URL": "https://example.com/a"},
		{"Hostname": "b.example.com", "State": "completed", "URL": "https://example.com/b"},
	}
	columns, dropped := columnsForSection("subdomains", rows, 100)
	if dropped != 0 || len(columns) < 3 {
		t.Fatalf("wide columns = %+v dropped=%d", columns, dropped)
	}
	if columns[0].Key != "Hostname" {
		t.Fatalf("preferred first column = %q", columns[0].Key)
	}
	narrow, dropped := columnsForSection("subdomains", rows, 24)
	if dropped == 0 || len(narrow) >= len(columns) {
		t.Fatalf("narrow columns = %+v dropped=%d", narrow, dropped)
	}
}

func TestTableDeltasDoNotPrefixRowsOrCursor(t *testing.T) {
	theme := testTheme(true)
	theme.plain = true
	rows := []tableRow{
		{"Host": "a.example.com"},
		{"Host": "b.example.com"},
		{"Host": "c.example.com"},
	}
	columns := []columnSpec{{Key: "Host", Title: "Host", Width: 20}}
	deltas := []query.DeltaClass{query.DeltaNew, query.DeltaChanged, query.DeltaNone}
	render := renderTableDeltas(theme, "hosts", rows, columns, 0, 0, 100, 10, 0, deltas)
	if got := sanitizeText(render.lines[2]); !strings.HasPrefix(got, "> a.example.com") {
		t.Fatalf("selected new row prefix = %q", got)
	}
	if got := sanitizeText(render.lines[3]); !strings.HasPrefix(got, "  b.example.com") {
		t.Fatalf("changed row prefix = %q", got)
	}
}

func TestRenderTableLinkRegionsAndRecordFields(t *testing.T) {
	theme := testTheme(true)
	rows := []tableRow{
		{"Hostname": "a.example.com", "URL": "https://example.com/a", "State": "running"},
		{"Hostname": "b.example.com", "URL": "https://example.com/b", "State": "completed"},
	}
	columns := []columnSpec{
		{Key: "Hostname", Title: "Hostname", Width: 16},
		{Key: "State", Title: "State", Width: 12},
		{Key: "URL", Title: "URL", Width: 26},
	}
	render := renderTable(theme, "subdomains", rows, columns, 0, 0, 100, 10, 3)
	if len(render.links) != 2 {
		t.Fatalf("links = %+v", render.links)
	}
	first := render.links[0]
	if first.URL != "https://example.com/a" || first.Y != 5 || first.X <= 0 {
		t.Fatalf("first link region = %+v", first)
	}
	if got, ok := hitTest(render.links, first.X, first.Y); !ok || got.URL != first.URL {
		t.Fatalf("hit test = %+v ok=%v", got, ok)
	}
	fields := recordFields(rows[0])
	if len(fields) != 3 || fields[0].Key != "Hostname" || fields[2].Key != "URL" {
		t.Fatalf("record fields = %+v", fields)
	}
	if fields[2].URL != "https://example.com/a" {
		t.Fatalf("record URL = %q", fields[2].URL)
	}
	if primaryRowURL(rows[1]) != "https://example.com/b" {
		t.Fatalf("primary URL = %q", primaryRowURL(rows[1]))
	}
}
