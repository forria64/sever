package tui

import (
	"strings"
	"testing"

	"github.com/forria64/sever/internal/query"
)

func TestWrapDisplayBreaksOnWordsAndHardBreaksLongWords(t *testing.T) {
	got := wrapDisplay("alpha beta gamma", 11)
	want := []string{"alpha beta", "gamma"}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("wrap = %q, want %q", got, want)
	}
	long := wrapDisplay("abcdefghijklmnop", 6)
	if len(long) != 3 || long[0] != "abcdef" || long[1] != "ghijkl" || long[2] != "mnop" {
		t.Fatalf("hard break = %q", long)
	}
	if got := wrapDisplay("", 10); len(got) != 1 || got[0] != "" {
		t.Fatalf("empty wrap = %q", got)
	}
	for _, line := range wrapDisplay("one two three four", 7) {
		if displayWidth(line) > 7 {
			t.Fatalf("line %q exceeds width", line)
		}
	}
}

func TestRecordCardWrapsLongValuesWithoutTrimming(t *testing.T) {
	app := newTestApp(t, &fakeService{})
	app.screen = screenDetail
	long := strings.Repeat("word ", 30)
	app.detail.recordOpen = true
	app.detail.recordRow = tableRow{"Event": strings.TrimRight(long, " ")}
	content, _ := app.renderFrame()
	plain := sanitizeText(content)
	// The tab bar legitimately ellipsizes on narrow terminals; the
	// assertion targets the record card body only.
	if idx := strings.Index(plain, "Record"); idx >= 0 {
		plain = plain[idx:]
	}
	if strings.Contains(plain, "...") {
		t.Fatalf("record card still trims: %q", plain)
	}
	if got := strings.Count(plain, "word"); got != 30 {
		t.Fatalf("wrapped value lost content: %d/30 words in %q", got, plain)
	}
}

func TestRecordCardFlexesToWrappedContent(t *testing.T) {
	app := newTestApp(t, &fakeService{})
	app.detail.recordOpen = true
	app.detail.recordRow = tableRow{"A": "short", "B": strings.Repeat("x ", 60)}
	fields, body, _ := app.recordGeometry(app.width)
	if len(body) <= len(fields) {
		t.Fatalf("wrapped body must exceed one line per field: %d lines, %d fields", len(body), len(fields))
	}
	for _, line := range body {
		if width := displayWidth(line.text); width > recordValueWidth(recordKeyWidth(fields), cardWidth(app.width)) {
			t.Fatalf("wrapped segment %q exceeds value width", line.text)
		}
	}
}

func TestRecordCardFixedSizeFillsBody(t *testing.T) {
	app := newTestApp(t, &fakeService{})
	app.screen = screenDetail
	app.detail.domain = "example.com"
	layout := app.layout()
	// A tiny record and a huge record must render the identical frame:
	// the card always fills the layout body.
	small := tableRow{"A": "1"}
	huge := tableRow{"A": strings.Repeat("word ", 200)}
	heights := map[int]bool{}
	for _, row := range []tableRow{small, huge} {
		app.detail.recordOpen = true
		app.detail.recordRow = row
		app.detail.recordCursor = 0
		app.detail.recordOffset = 0
		content, _ := app.renderFrame()
		lines := strings.Split(content, "\n")
		top, bottom := -1, -1
		for y, line := range lines {
			if strings.Contains(sanitizeText(line), "╭─ Record") {
				top = y
			}
			if strings.Contains(sanitizeText(line), "╰") && top >= 0 && bottom < 0 {
				bottom = y
			}
		}
		if top < 0 || bottom < 0 {
			t.Fatalf("record card frame not found\n%s", content)
		}
		if top != layout.Body.Y || bottom != layout.Body.Y+layout.Body.H-1 {
			t.Fatalf("record card spans lines [%d,%d], want body [%d,%d]",
				top, bottom, layout.Body.Y, layout.Body.Y+layout.Body.H-1)
		}
		heights[bottom-top+1] = true
	}
	if len(heights) != 1 {
		t.Fatalf("record card height varies with content: %v", heights)
	}
}

func TestRecordCardScrollKeepsSelectedFieldVisible(t *testing.T) {
	app := newTestApp(t, &fakeService{})
	app.width = 60
	app.height = 12
	app.detail.recordOpen = true
	app.detail.recordRow = tableRow{
		"A": strings.Repeat("a ", 40),
		"B": strings.Repeat("b ", 40),
		"C": "tail",
	}
	app.detail.recordCursor = 2
	visible := app.cardVisibleRows()
	fields, lines, _ := app.recordGeometry(app.width)
	app.scrollRecordCard(fields, lines, visible)
	first, count := recordFieldSpan(lines, app.detail.recordCursor)
	if first < app.detail.recordOffset || first+count > app.detail.recordOffset+visible {
		t.Fatalf("selected field lines [%d,%d) outside window [%d,%d)",
			first, first+count, app.detail.recordOffset, app.detail.recordOffset+visible)
	}
}

func TestDetailCardWrapsRowsWithoutTrimming(t *testing.T) {
	theme := testTheme(true)
	long := strings.Repeat("token ", 25)
	groups := []query.GroupView{{
		Name: "Sinks",
		Rows: []query.RowView{{Values: map[string]string{
			"Sink": strings.TrimRight(long, " "),
			"Kind": "dom-xss",
		}}},
	}}
	lines := detailCardLines(theme, groups, "", 50, 0)
	joined := ""
	for _, line := range lines {
		joined += sanitizeText(line.styled) + "\n"
	}
	if strings.Contains(joined, "...") {
		t.Fatalf("detail card still trims: %q", joined)
	}
	if got := strings.Count(joined, "token"); got != 25 {
		t.Fatalf("wrapped row lost content: %d/25 tokens in %q", got, joined)
	}
	if !strings.Contains(joined, "Kind=dom-xss") {
		t.Fatalf("second field missing: %q", joined)
	}
}

func TestDetailCardScrollKeepsSelectedRowLinesVisible(t *testing.T) {
	app := newTestApp(t, &fakeService{})
	app.width = 60
	app.height = 12
	groups := []query.GroupView{
		{Name: "One", Rows: []query.RowView{
			{Values: map[string]string{"A": strings.Repeat("word ", 30)}},
			{Values: map[string]string{"B": strings.Repeat("word ", 30)}},
			{Values: map[string]string{"C": "tail"}},
		}},
	}
	visible := app.height - 5
	cursor, offset := 2, 0
	app.scrollDetailCard(groups, "", &cursor, &offset, &detailCardCache{})
	inner := cardWidth(app.width) - 4
	lines := detailCardLines(testTheme(true), groups, "", inner, cursor)
	first, count := -1, 0
	for i, line := range lines {
		if line.row != nil && line.rowIndex == cursor {
			if first < 0 {
				first = i
			}
			count++
		}
	}
	if first < offset || first+count > offset+visible {
		t.Fatalf("selected row lines [%d,%d) outside window [%d,%d)",
			first, first+count, offset, offset+visible)
	}
}

func TestDetailCardLinksSurviveWrapping(t *testing.T) {
	theme := testTheme(true)
	groups := []query.GroupView{{
		Name: "Pages",
		Rows: []query.RowView{{Values: map[string]string{
			"URL": "https://example.com/" + strings.Repeat("path/", 12),
		}}},
	}}
	lines := detailCardLines(theme, groups, "", 40, 0)
	pieces := 0
	for _, line := range lines {
		pieces += len(line.pieces)
	}
	if pieces == 0 {
		t.Fatal("no link pieces after wrapping")
	}
	for _, line := range lines {
		for _, piece := range line.pieces {
			if piece.url == "" || piece.w <= 0 {
				t.Fatalf("bad link piece %+v", piece)
			}
		}
	}
}

func TestSummaryViewWrapsInsteadOfTrimming(t *testing.T) {
	view := query.SummaryView{
		Domain: "example.com",
		MailRecords: []query.MailRecord{{
			Protocol: "spf", Key: "example.com",
			Value: strings.Repeat("v=spf1 include:", 20) + " all",
		}},
	}
	lines := (&App{}).summaryViewLines(view, 40)
	joined := ""
	for _, line := range lines {
		joined += sanitizeText(line) + "\n"
	}
	if strings.Contains(joined, "...") {
		t.Fatalf("summary still trims: %q", joined)
	}
	if got := strings.Count(joined, "v=spf1"); got != 20 {
		t.Fatalf("wrapped record lost content: %d/20 segments", got)
	}
}

func TestSummaryViewScrollsWrappedBody(t *testing.T) {
	app := newTestApp(t, &fakeService{})
	app.screen = screenDetail
	app.detail.domain = "example.com"
	app.detail.section = "summary"
	long := strings.Repeat("segment ", 40)
	app.detail.summaryView = loadState[query.SummaryView]{
		status: loadLoaded, hasData: true, gen: 1,
		data: query.SummaryView{
			Domain: "example.com",
			Scope: []query.ScopeEntry{{
				Entry: strings.TrimSpace(long), Kind: "wildcard", Mode: "include",
			}},
		},
	}
	app.width = 90
	app.height = 16
	layout := app.layout()
	app.detail.summaryY = 0
	lines, _ := app.renderSummaryViewBody(layout, nil)
	plain := ""
	for _, line := range lines {
		plain += sanitizeText(line) + "\n"
	}
	if strings.Contains(plain, "...") {
		t.Fatalf("summary body trims instead of wrapping: %q", plain)
	}
	total := len(app.summaryViewLines(app.detail.summaryView.data, layout.W))
	if total <= len(lines) {
		t.Fatalf("body must exceed the window for scrolling: %d lines in %d rows", total, len(lines))
	}
	app.detail.summaryY = total
	lines, _ = app.renderSummaryViewBody(layout, nil)
	joined := ""
	for _, line := range lines {
		joined += sanitizeText(line) + "\n"
	}
	body := app.summaryViewLines(app.detail.summaryView.data, layout.W)
	for _, want := range body[max(0, total-len(lines)):total] {
		if !strings.Contains(joined, sanitizeText(want)) {
			t.Fatalf("scrolling to the end misses body line %q; window showed %q", sanitizeText(want), joined)
		}
	}
}

func TestDetailCardFixedSizeFillsBody(t *testing.T) {
	app := newTestApp(t, &fakeService{})
	app.screen = screenDetail
	app.detail.domain = "example.com"
	app.detail.section = "hosts"
	layout := app.layout()
	tiny := []query.GroupView{{Name: "G", Rows: []query.RowView{
		{Values: map[string]string{"A": "1"}},
	}}}
	huge := []query.GroupView{{Name: "G", Rows: []query.RowView{
		{Values: map[string]string{"A": strings.Repeat("word ", 300)}},
	}}}
	heights := map[int]bool{}
	for _, groups := range [][]query.GroupView{tiny, huge} {
		app.detail.hosts.detailOpen = true
		app.detail.hosts.detailLoad = loadState[query.HostDetail]{
			status: loadLoaded, hasData: true, gen: 1,
			data: query.HostDetail{Groups: groups},
		}
		app.detail.hosts.detailCursor = 0
		app.detail.hosts.detailOffset = 0
		content, _ := app.renderFrame()
		lines := strings.Split(content, "\n")
		top, bottom := -1, -1
		for y, line := range lines {
			if strings.Contains(sanitizeText(line), "╭─ Host:") && top < 0 {
				top = y
			}
			if strings.Contains(sanitizeText(line), "╰") && top >= 0 && bottom < 0 {
				bottom = y
			}
		}
		if top < 0 || bottom < 0 {
			t.Fatalf("host detail card frame not found\n%s", content)
		}
		if top != layout.Body.Y || bottom != layout.Body.Y+layout.Body.H-1 {
			t.Fatalf("detail card spans lines [%d,%d], want body [%d,%d]",
				top, bottom, layout.Body.Y, layout.Body.Y+layout.Body.H-1)
		}
		heights[bottom-top+1] = true
	}
	if len(heights) != 1 {
		t.Fatalf("detail card height varies with content: %v", heights)
	}
}

func TestDetailCardHintAtBottom(t *testing.T) {
	app := newTestApp(t, &fakeService{})
	app.screen = screenDetail
	app.detail.domain = "example.com"
	app.detail.section = "hosts"
	app.detail.hosts.detailOpen = true
	app.detail.hosts.detailLoad = loadState[query.HostDetail]{
		status: loadLoaded, hasData: true, gen: 1,
		data: query.HostDetail{Groups: []query.GroupView{{Name: "G", Rows: []query.RowView{
			{Values: map[string]string{"A": "1"}},
		}}}},
	}
	content, _ := app.renderFrame()
	lines := strings.Split(content, "\n")
	bottom := -1
	for y, line := range lines {
		if strings.Contains(sanitizeText(line), "╰") {
			bottom = y
		}
	}
	if bottom < 1 {
		t.Fatalf("card bottom not found\n%s", content)
	}
	hint := sanitizeText(lines[bottom-1])
	if !strings.Contains(hint, "j/k scroll") || !strings.Contains(hint, "esc close") {
		t.Fatalf("nav hint not on the card's last content line: %q", hint)
	}
}
