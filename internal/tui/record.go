package tui

import "sort"

type recordField struct {
	Key   string
	Value string
	URL   string
}

func recordFields(row tableRow) []recordField {
	keys := make([]string, 0, len(row))
	for key := range row {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	fields := make([]recordField, 0, len(keys))
	for _, key := range keys {
		value := row[key]
		safe, ok := safeURL(value)
		if !ok {
			safe = ""
		}
		fields = append(fields, recordField{
			Key: sanitizeText(key), Value: sanitizeText(value), URL: safe,
		})
	}
	return fields
}

func primaryRowURL(row tableRow) string {
	for _, field := range recordFields(row) {
		if field.URL != "" {
			return field.URL
		}
	}
	return ""
}

// recordLine is one wrapped line of the record card body.
type recordLine struct {
	field int    // owning field index
	key   string // padded key on the field's first line, blank after
	text  string // wrapped value segment
	url   string // hyperlink target when non-empty
	first bool   // first line of its field
}

func recordKeyWidth(fields []recordField) int {
	keyWidth := 4
	for _, field := range fields {
		if w := displayWidth(field.Key); w > keyWidth {
			keyWidth = w
		}
	}
	if keyWidth > 24 {
		keyWidth = 24
	}
	return keyWidth
}

func recordValueWidth(keyWidth, cardWidth int) int {
	inner := cardWidth - 4
	if inner < 1 {
		inner = 1
	}
	valueWidth := inner - (2 + keyWidth + 2)
	if valueWidth < 4 {
		valueWidth = 4
	}
	return valueWidth
}

// recordCardLines wraps every field value into card body lines so no
// value is ever trimmed; continuation lines align under the value.
func recordCardLines(fields []recordField, keyWidth, valueWidth int) []recordLine {
	out := make([]recordLine, 0, len(fields))
	for i, field := range fields {
		for j, segment := range wrapDisplay(field.Value, valueWidth) {
			line := recordLine{field: i, text: segment, url: field.URL, first: j == 0}
			if j == 0 {
				line.key = padRight(truncateDisplay(field.Key, keyWidth), keyWidth)
			} else {
				line.key = spaces(keyWidth)
			}
			out = append(out, line)
		}
	}
	return out
}

// recordFieldSpan reports the line range of one field in the card body.
func recordFieldSpan(lines []recordLine, field int) (first, count int) {
	first, count = -1, 0
	for i, line := range lines {
		if line.field != field {
			continue
		}
		if first < 0 {
			first = i
		}
		count++
	}
	if first < 0 {
		first = 0
	}
	return first, count
}

// recordGeometry derives the wrapped card body for the given terminal
// size; the update path and the renderer share it so the scroll offset
// stays line-accurate.
func (m *App) recordGeometry(width int) ([]recordField, []recordLine, int) {
	fields := recordFields(m.detail.recordRow)
	keyWidth := recordKeyWidth(fields)
	valueWidth := recordValueWidth(keyWidth, cardWidth(width))
	lines := recordCardLines(fields, keyWidth, valueWidth)
	return fields, lines, keyWidth
}

// scrollRecordCard keeps the selected field fully visible; the offset
// is a line offset owned by the update path.
func (m *App) scrollRecordCard(fields []recordField, lines []recordLine, visible int) {
	m.detail.recordCursor = clampCursor(m.detail.recordCursor, len(fields))
	selFirst, selCount := recordFieldSpan(lines, m.detail.recordCursor)
	offset := m.detail.recordOffset
	if selFirst < offset {
		offset = selFirst
	}
	if selFirst+selCount > offset+visible {
		offset = selFirst + selCount - visible
	}
	if max := len(lines) - visible; offset > max {
		offset = max
	}
	if offset < 0 {
		offset = 0
	}
	m.detail.recordOffset = offset
}

func (m *App) overlayRecordCard(lines []string, width, height int) []hitRegion {
	_, _, keyWidth := m.recordGeometry(width)
	cardW := cardWidth(width)
	cardH := cardHeight(m.layout())
	startY := m.layout().Body.Y
	left := 0
	cardLines, hits := m.renderRecordCard(cardW, cardH, startY, left, keyWidth)
	for i, line := range cardLines {
		y := startY + i
		if y >= 0 && y < len(lines) {
			lines[y] = overlayCardLine(line, left, cardW, width)
		}
	}
	return hits
}

func (m *App) renderRecordCard(width, height, topY, leftX, keyWidth int) ([]string, []hitRegion) {
	theme := m.theme
	fields, lines, _ := m.recordGeometry(width)
	cursor := clampCursor(m.detail.recordCursor, len(fields))
	visible := height - 3
	if visible < 1 {
		visible = 1
	}
	offset := m.detail.recordOffset
	if max := len(lines) - visible; offset > max {
		offset = max
	}
	if offset < 0 {
		offset = 0
	}
	cardLines := []string{cardTopLine(theme, "Record", width)}
	links := []hitRegion{}
	for i := offset; i < len(lines) && len(cardLines) < height-2; i++ {
		line := lines[i]
		lineY := topY + len(cardLines)
		marker := "  "
		if line.field == cursor {
			marker = "> "
		}
		markerText := marker
		keyColor, colonColor, valueColor, linkColor := theme.Text, theme.Muted, theme.Text, theme.Link
		if line.field == cursor {
			markerText = theme.bold(theme.Accent, marker)
			keyColor, colonColor, valueColor, linkColor = theme.Accent, theme.Accent, theme.Accent, theme.Accent
		}
		prefix := markerText
		valueX := 6 + keyWidth
		if !line.first {
			prefix = spaces(2 + keyWidth + 2)
		} else {
			prefix += theme.render(keyColor, line.key) + theme.render(colonColor, ": ")
		}
		if line.url != "" {
			rendered := prefix +
				theme.hyperlink(linkColor, line.url, line.text,
					linkID(m.detail.domain, fields[line.field].Key, line.url))
			links = append(links, hitRegion{
				X: leftX + valueX, Y: lineY, W: displayWidth(line.text),
				Action: hitLink, URL: line.url,
			})
			cardLines = append(cardLines, cardContentLine(theme, rendered, width))
			continue
		}
		if line.field == cursor {
			rendered := prefix + theme.bold(theme.Accent, line.text)
			cardLines = append(cardLines, cardContentLine(theme, rendered, width))
			continue
		}
		rendered := prefix + theme.render(valueColor, line.text)
		cardLines = append(cardLines, cardContentLine(theme, rendered, width))
	}
	for len(cardLines) < height-2 {
		cardLines = append(cardLines, cardContentLine(theme, "", width))
	}
	cardLines = append(cardLines,
		cardContentLine(theme, theme.render(theme.Muted,
			"j/k move  pgup/pgdn page  o open link  enter link  esc close"), width),
		cardBottomLine(theme, width))
	return cardLines, links
}
