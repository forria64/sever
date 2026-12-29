package tui

import (
	"sort"
	"strings"

	"github.com/forria64/sever/internal/query"
)

func deltaColor(theme Theme, delta query.DeltaClass) ThemeToken {
	if delta == query.DeltaNew {
		return theme.Success
	}
	return theme.Warning
}

func (m *App) renderHostsBody(layout frameLayout, lines []string) ([]string, []hitRegion) {
	h := &m.detail.hosts
	theme := m.theme
	if h.search != "" {
		m.addWarning("showing filtered hosts for: " + h.search)
	}
	state := &h.load
	if state.status == loadError && state.stale {
		m.addWarning("stale: " + errorText(state.err))
	}
	if state.status == loadError && !state.stale {
		m.addError(errorText(state.err))
		return append(lines, theme.render(theme.Muted, "press r to retry")), nil
	}
	if state.status == loadLoading && !state.hasData {
		return append(lines, theme.render(theme.Muted, "loading hosts...")), nil
	}
	hosts := state.data.Rows
	if len(hosts) == 0 {
		return append(lines, theme.render(theme.Muted, "no hosts observed")), nil
	}
	rows := make([]tableRow, 0, len(hosts))
	deltas := make([]query.DeltaClass, 0, len(hosts))
	for _, host := range hosts {
		rows = append(rows, tableRow{
			"Host":  sanitizeText(host.Domain),
			"Class": sanitizeText(host.Class),
		})
		deltas = append(deltas, host.Delta)
	}
	if state.data.Truncated {
		m.addWarning("hosts truncated: showing " + intText(len(hosts)) + " of " + intText(state.data.Total))
	}
	columns, dropped := columnsForSection("hosts", rows, layout.W)
	if dropped > 0 {
		m.addWarning("columns hidden: " + intText(dropped))
	}
	height := layout.H - len(lines)
	table := renderTableDeltas(theme, "hosts", rows, columns, h.cursor, h.offset,
		layout.W, height, layout.Y+len(lines), deltas)
	lines = append(lines, table.lines...)
	return lines, table.links
}

func (m *App) renderIPsBody(layout frameLayout, lines []string) ([]string, []hitRegion) {
	s := &m.detail.ips
	theme := m.theme
	if s.search != "" {
		m.addWarning("showing filtered ips for: " + s.search)
	}
	state := &s.load
	if state.status == loadError && state.stale {
		m.addWarning("stale: " + errorText(state.err))
	}
	if state.status == loadError && !state.stale {
		m.addError(errorText(state.err))
		return append(lines, theme.render(theme.Muted, "press r to retry")), nil
	}
	if state.status == loadLoading && !state.hasData {
		return append(lines, theme.render(theme.Muted, "loading ips...")), nil
	}
	ips := state.data.Rows
	if len(ips) == 0 {
		return append(lines, theme.render(theme.Muted, "no ip records")), nil
	}
	rows := make([]tableRow, 0, len(ips))
	deltas := make([]query.DeltaClass, 0, len(ips))
	for _, ip := range ips {
		rows = append(rows, tableRow{
			"IP":  sanitizeText(ip.IP),
			"ASN": sanitizeText(ip.ASNName),
		})
		deltas = append(deltas, ip.Delta)
	}
	if state.data.Truncated {
		m.addWarning("ips truncated: showing " + intText(len(ips)) + " of " + intText(state.data.Total))
	}
	columns, dropped := columnsForSection("ips", rows, layout.W)
	if dropped > 0 {
		m.addWarning("columns hidden: " + intText(dropped))
	}
	height := layout.H - len(lines)
	table := renderTableDeltas(theme, "ips", rows, columns, s.cursor, s.offset,
		layout.W, height, layout.Y+len(lines), deltas)
	lines = append(lines, table.lines...)
	return lines, table.links
}

type linkPiece struct {
	x   int
	w   int
	url string
}

// detailCardLine is one rendered line of a detail overlay card body;
// row lines carry link pieces relative to the card content column.
type detailCardLine struct {
	styled   string
	row      *query.RowView
	rowIndex int
	pieces   []linkPiece
}

// cardHeight is the fixed overlay card height: it fills the layout
// body so every card shares the same footprint above the table area.
func cardHeight(layout frameLayout) int {
	h := layout.Body.H
	if h < 4 {
		h = 4
	}
	return h
}

func cardWidth(screenWidth int) int {
	width := screenWidth
	if width > 96 {
		width = 96
	}
	if width < 40 {
		width = screenWidth
	}
	return width
}

func cardTopLine(theme Theme, title string, width int) string {
	titleText := "─ " + sanitizeText(title) + " "
	maxTitle := width - 4
	if maxTitle < 0 {
		maxTitle = 0
	}
	titleText = truncateDisplay(titleText, maxTitle)
	fill := width - 2 - displayWidth(titleText)
	if fill < 0 {
		fill = 0
	}
	return theme.bold(theme.Accent, "╭"+titleText+strings.Repeat("─", fill)+"╮")
}

func cardBottomLine(theme Theme, width int) string {
	n := width - 2
	if n < 0 {
		n = 0
	}
	return theme.bold(theme.Accent, "╰"+strings.Repeat("─", n)+"╯")
}

func cardContentLine(theme Theme, content string, width int) string {
	inner := width - 4
	if inner < 1 {
		inner = 1
	}
	return theme.render(theme.Accent, "│ ") +
		padRight(truncateDisplay(content, inner), inner) +
		theme.render(theme.Accent, " │")
}

func (m *App) overlayHostDetailCard(lines []string, width, height int) []hitRegion {
	state := &m.detail.hosts.detailLoad
	message := detailCardMessage(state.err, state.status, state.stale, state.hasData,
		"loading host detail...")
	if state.status == loadError {
		if state.stale {
			m.addWarning("stale: " + errorText(state.err))
		} else {
			m.addError(errorText(state.err))
		}
	}
	notice := ""
	if state.hasData {
		notice = detailTruncationNotice(state.data.Truncated, state.data.DeltaTruncated, state.data.Groups)
	}
	title := "Host: " + sanitizeText(m.detail.hosts.selectedHost)
	if notice != "" {
		title += " [" + notice + "]"
	}
	message = joinDetailMessage(message, notice)
	return m.overlayDetailCard(lines, width, title, state.data.Groups, message,
		&m.detail.hosts.detailCursor, &m.detail.hosts.detailOffset, &m.detail.hosts.detailCache)
}

func (m *App) overlayIPDetailCard(lines []string, width, height int) []hitRegion {
	state := &m.detail.ips.detailLoad
	message := detailCardMessage(state.err, state.status, state.stale, state.hasData,
		"loading ip detail...")
	if state.status == loadError {
		if state.stale {
			m.addWarning("stale: " + errorText(state.err))
		} else {
			m.addError(errorText(state.err))
		}
	}
	notice := ""
	if state.hasData {
		notice = detailTruncationNotice(state.data.Truncated, state.data.DeltaTruncated, state.data.Groups)
	}
	title := "IP: " + sanitizeText(m.detail.ips.selectedIP)
	if notice != "" {
		title += " [" + notice + "]"
	}
	message = joinDetailMessage(message, notice)
	return m.overlayDetailCard(lines, width, title, state.data.Groups, message,
		&m.detail.ips.detailCursor, &m.detail.ips.detailOffset, &m.detail.ips.detailCache)
}

// detailCardMessage renders the load-state banner shown above a detail
// card body; empty when the card has clean data.
func detailCardMessage(err error, status loadStatus, stale, hasData bool, loading string) string {
	if status == loadError {
		if stale {
			return "stale: " + errorText(err)
		}
		return "error: " + errorText(err)
	}
	if status == loadLoading && !hasData {
		return loading
	}
	return ""
}

// detailRowCount counts the selectable rows across all detail groups.
func detailRowCount(groups []query.GroupView) int {
	count := 0
	for _, group := range groups {
		count += len(group.Rows)
	}
	return count
}

func detailGroupRowCount(groups []query.GroupView, key string) int {
	for _, group := range groups {
		if group.Key == key {
			return len(group.Rows)
		}
	}
	return 0
}

func detailGroupKeys(groups []query.GroupView) []string {
	keys := make([]string, 0, len(groups))
	for _, group := range groups {
		if group.Key != "" {
			keys = append(keys, group.Key)
		}
	}
	return keys
}

func nextDetailCursor(groups []query.GroupView, group string, current, step, pageSize int) (int, bool) {
	if group == "" {
		return 0, false
	}
	var selected *query.GroupView
	for i := range groups {
		if groups[i].Key == group {
			selected = &groups[i]
			break
		}
	}
	if selected == nil {
		return 0, false
	}
	if step > 0 {
		if selected.NextCursor == nil {
			return 0, false
		}
		return *selected.NextCursor, true
	}
	if pageSize < 1 {
		pageSize = len(selected.Rows)
	}
	if pageSize < 1 {
		return 0, false
	}
	previous := current - pageSize
	if previous < 0 {
		previous = 0
	}
	if previous == current {
		return 0, false
	}
	return previous, true
}

func detailTruncationNotice(truncated, deltaTruncated bool, groups []query.GroupView) string {
	var parts []string
	if truncated {
		parts = append(parts, "truncated")
	}
	if deltaTruncated {
		parts = append(parts, "delta truncated")
	}
	for _, group := range groups {
		if group.Truncated {
			parts = append(parts, group.Key+" skipped="+intText(group.Skipped))
		}
	}
	return strings.Join(parts, "; ")
}

func joinDetailMessage(message, notice string) string {
	switch {
	case message == "":
		return notice
	case notice == "":
		return message
	default:
		return message + "  " + notice
	}
}

// detailCardScroll computes the line offset that keeps the selected
// detail row fully visible in a wrapped card body.
func detailCardScroll(lines []detailCardLine, cursor, offset, visible int) int {
	selFirst, selCount := -1, 0
	for i, line := range lines {
		if line.row != nil && line.rowIndex == cursor {
			selFirst = i
			break
		}
	}
	if selFirst >= 0 {
		for _, line := range lines {
			if line.row != nil && line.rowIndex == cursor {
				selCount++
			}
		}
	} else {
		selFirst = 0
	}
	if selFirst < offset {
		offset = selFirst
	}
	if selCount > 0 && selFirst+selCount > offset+visible {
		offset = selFirst + selCount - visible
	}
	maxOffset := len(lines) - visible
	if maxOffset < 0 {
		maxOffset = 0
	}
	if offset > maxOffset {
		offset = maxOffset
	}
	if offset < 0 {
		offset = 0
	}
	return offset
}

// detailCardLines builds every wrapped line of a detail overlay card
// body: the load banner, group headers, and fully wrapped row lines.
func detailCardLines(theme Theme, groups []query.GroupView, message string, width, cursor int) []detailCardLine {
	var lines []detailCardLine
	if message != "" {
		lines = append(lines, detailCardLine{
			styled: theme.render(theme.Muted, truncateDisplay(sanitizeText(message), width)),
		})
	}
	rowIndex := 0
	for _, group := range groups {
		if len(group.Rows) == 0 {
			continue
		}
		line := "── " + sanitizeText(group.Name) + " (" + intText(len(group.Rows)) +
			" of " + intText(group.Total) + ")"
		if group.Skipped > 0 {
			line += " skipped=" + intText(group.Skipped)
		}
		line += " ──"
		lines = append(lines, detailCardLine{
			styled: theme.bold(theme.Accent, truncateDisplay(line, width)),
		})
		for i := range group.Rows {
			lines = append(lines, detailRowLines(theme, &group.Rows[i],
				rowIndex == cursor, width, rowIndex)...)
			rowIndex++
		}
	}
	if len(lines) == 0 {
		lines = append(lines, detailCardLine{
			styled: theme.render(theme.Muted, "no detail rows"),
		})
	}
	return lines
}

func (m *App) overlayDetailCard(
	lines []string, width int, title string, groups []query.GroupView, message string,
	cursor, offset *int, cache *detailCardCache,
) []hitRegion {
	theme := m.theme
	cardW := cardWidth(width)
	inner := cardW - 4
	if inner < 1 {
		inner = 1
	}
	rowCount := detailRowCount(groups)
	cursorValue := 0
	if rowCount > 0 {
		cursorValue = clampCursor(*cursor, rowCount)
	}
	body2 := cache.get(theme, groups, message, inner, cursorValue)
	cardH := cardHeight(m.layout())
	visible := cardH - 3
	if visible < 1 {
		visible = 1
	}
	offsetValue := detailCardScroll(body2, cursorValue, *offset, visible)
	startY := m.layout().Body.Y
	left := 0
	body := []string{cardTopLine(theme, title, cardW)}
	var hits []hitRegion
	for i := offsetValue; i < len(body2) && len(body) < cardH-2; i++ {
		line := body2[i]
		y := startY + len(body)
		if line.row != nil {
			for _, piece := range line.pieces {
				hits = append(hits, hitRegion{
					X: left + 2 + piece.x, Y: y, W: piece.w, Action: hitLink, URL: piece.url,
				})
			}
		}
		body = append(body, cardContentLine(theme, line.styled, cardW))
	}
	for len(body) < cardH-2 {
		body = append(body, cardContentLine(theme, "", cardW))
	}
	body = append(body,
		cardContentLine(theme, theme.render(theme.Muted,
			"j/k scroll  [ ] group  n/p page  enter record  o open link  esc close  r refresh  ? help"), cardW),
		cardBottomLine(theme, cardW))
	for i, line := range body {
		y := startY + i
		if y >= 0 && y < len(lines) {
			lines[y] = overlayCardLine(line, left, cardW, width)
		}
	}
	return hits
}

type rowSpanKind int

const (
	rowSpanText rowSpanKind = iota
	rowSpanPunct
	rowSpanLink
)

type rowSpan struct {
	start, end int
	kind       rowSpanKind
	url        string
	key        string
}

// detailRowParts flattens a detail row into plain text plus styled
// spans; the plain text excludes the two-character row prefix so every
// wrapped continuation line can share the same indent.
func detailRowParts(row *query.RowView) (string, []rowSpan) {
	keys := make([]string, 0, len(row.Values))
	for key := range row.Values {
		keys = append(keys, key)
	}
	sort.Slice(keys, func(i, j int) bool {
		ui, uj := strings.Contains(keys[i], "URL"), strings.Contains(keys[j], "URL")
		if ui != uj {
			return ui
		}
		return keys[i] < keys[j]
	})
	var plain strings.Builder
	var spans []rowSpan
	first := true
	for _, key := range keys {
		value := sanitizeText(normalizeTimestampValue(row.Values[key]))
		if value == "" {
			continue
		}
		joiner := ""
		if !first {
			joiner = "  "
		}
		first = false
		prefixLen := plain.Len()
		plain.WriteString(joiner)
		plain.WriteString(key)
		spans = append(spans, rowSpan{prefixLen, plain.Len(), rowSpanText, "", key})
		eqStart := plain.Len()
		plain.WriteString("=")
		spans = append(spans, rowSpan{eqStart, plain.Len(), rowSpanPunct, "", key})
		valStart := plain.Len()
		plain.WriteString(value)
		kind, url := rowSpanText, ""
		if safe, ok := safeURL(strings.TrimSpace(value)); ok {
			kind, url = rowSpanLink, safe
		}
		spans = append(spans, rowSpan{valStart, plain.Len(), kind, url, key})
	}
	return plain.String(), spans
}

// detailRowLines wraps one detail row into card body lines, re-applying
// the row's styling to every wrapped line and collecting link pieces so
// no evidence is trimmed away.
func detailRowLines(theme Theme, row *query.RowView, selected bool, width, rowIndex int) []detailCardLine {
	prefix := "  "
	if selected {
		prefix = "> "
	}
	textColor := theme.Text
	delta := row.Delta == query.DeltaNew || row.Delta == query.DeltaChanged
	if selected {
		textColor = theme.Accent
	} else if delta {
		textColor = deltaColor(theme, row.Delta)
	}
	punctColor := theme.Muted
	linkColor := theme.Link
	if selected || delta {
		punctColor = textColor
		linkColor = textColor
	}
	plain, spans := detailRowParts(row)
	wrapWidth := width - 2
	if wrapWidth < 1 {
		wrapWidth = 1
	}
	ranges := wrapSpans(plain, wrapWidth)
	lines := make([]detailCardLine, 0, len(ranges))
	for i, r := range ranges {
		var content strings.Builder
		var pieces []linkPiece
		linePrefix := prefix
		if i > 0 {
			linePrefix = "  "
		}
		if selected && i == 0 {
			content.WriteString(theme.bold(textColor, linePrefix))
		} else {
			content.WriteString(linePrefix)
		}
		x := displayWidth(linePrefix)
		for _, span := range spans {
			pieceStart, pieceEnd := span.start, span.end
			if pieceEnd <= r[0] || pieceStart >= r[1] {
				continue
			}
			if pieceStart < r[0] {
				pieceStart = r[0]
			}
			if pieceEnd > r[1] {
				pieceEnd = r[1]
			}
			piece := plain[pieceStart:pieceEnd]
			pieceX := x + displayWidth(plain[r[0]:pieceStart])
			switch span.kind {
			case rowSpanLink:
				content.WriteString(theme.hyperlink(linkColor, span.url, piece,
					linkID("detail", span.key, span.url)))
				pieces = append(pieces, linkPiece{x: pieceX, w: displayWidth(piece), url: span.url})
			case rowSpanPunct:
				content.WriteString(theme.render(punctColor, piece))
			default:
				content.WriteString(theme.render(textColor, piece))
			}
		}
		lines = append(lines, detailCardLine{
			styled: content.String(), row: row, rowIndex: rowIndex, pieces: pieces,
		})
	}
	return lines
}

func (m *App) renderSummaryViewBody(layout frameLayout, lines []string) ([]string, []hitRegion) {
	state := &m.detail.summaryView
	theme := m.theme
	if state.status == loadError && state.stale {
		m.addWarning("stale: " + errorText(state.err))
	}
	if state.status == loadError && !state.stale {
		m.addError(errorText(state.err))
		return append(lines, theme.render(theme.Muted, "press r to retry")), nil
	}
	if state.status == loadLoading && !state.hasData {
		return append(lines, theme.render(theme.Muted, "loading summary...")), nil
	}
	body := m.summaryViewLines(state.data, layout.W)
	visible := layout.H - len(lines)
	if visible < 1 {
		visible = 1
	}
	maxY := len(body) - visible
	if maxY < 0 {
		maxY = 0
	}
	start := m.detail.summaryY
	if start > maxY {
		start = maxY
	}
	if start < 0 {
		start = 0
	}
	if start > len(body) {
		start = len(body)
	}
	end := start + visible
	if end > len(body) {
		end = len(body)
	}
	lines = append(lines, body[start:end]...)
	return lines, nil
}

func (m *App) summaryViewLines(view query.SummaryView, width int) []string {
	theme := m.theme
	accentBold := theme.Accent
	accentBold.Bold = true
	var lines []string
	lines = summarySectionHeader(lines, theme, "Latest run", "")
	if view.Run == nil {
		lines = append(lines, theme.render(theme.Muted, "  none"))
	} else {
		stateText := statusIconGlyph(view.Run.State, "") + " " + sanitizeText(view.Run.State)
		lines = append(lines, summaryKeyValue(theme, "run", int64Text(view.Run.ID), 9, accentBold, width)...)
		lines = append(lines, summaryKeyValue(theme, "state", stateText, 9, statusColor(theme, view.Run.State), width)...)
		lines = append(lines, summaryKeyValue(theme, "stage", sanitizeText(view.Run.Stage), 9, theme.Text, width)...)
		lines = append(lines, summaryKeyValue(theme, "started", formatTimestampString(view.Run.StartedAt), 9, theme.Text, width)...)
		if view.Run.FinishedAt != "" {
			lines = append(lines, summaryKeyValue(theme, "finished", formatTimestampString(view.Run.FinishedAt), 9, theme.Text, width)...)
		}
	}
	lines = summarySectionHeader(lines, theme, "Evidence counts", "")
	metrics := []summaryMetric{
		{"hosts", intText(view.Counts.Hosts)},
		{"ips", intText(view.Counts.IPs)},
		{"urls", intText(view.Counts.URLs)},
		{"endpoints", intText(view.Counts.Endpoints)},
		{"secrets", intText(view.Counts.Secrets)},
		{"specs", intText(view.Counts.Specs)},
		{"cves", intText(view.Counts.CVEs)},
	}
	lines = append(lines, summaryMetricLines(theme, metrics, accentBold, width)...)
	if view.CountsTruncated {
		m.addWarning("evidence counts truncated")
	}
	lines = summarySectionHeader(lines, theme, "Headers used", "("+intText(len(view.ResearcherHeaders))+")")
	if len(view.ResearcherHeaders) == 0 {
		lines = append(lines, theme.render(theme.Muted, "  none"))
	}
	for _, header := range view.ResearcherHeaders {
		pieces := []summaryPiece{
			{"• ", theme.Accent},
			{sanitizeText(header.Name), accentBold},
			{"  ", theme.Muted},
			{sanitizeText(header.Value), theme.Text},
		}
		if header.SetRunID != 0 {
			pieces = append(pieces, summaryPiece{"  (run " + int64Text(header.SetRunID) + ")", theme.Muted})
		}
		lines = append(lines, summaryWrapped(theme, pieces, width, "  ", "    ")...)
	}
	scopeDetail := "(" + intText(len(view.Scope)) + ")"
	if view.ScopeImplicitDefault {
		scopeDetail = "apex default"
	}
	lines = summarySectionHeader(lines, theme, "Complete scope", scopeDetail)
	if view.ScopeImplicitDefault {
		pieces := []summaryPiece{
			{"apex default  ", theme.Muted},
			{sanitizeText(view.Apex), accentBold},
			{"  all subdomains; no exclusions", theme.Muted},
		}
		lines = append(lines, summaryWrapped(theme, pieces, width, "  ", "    ")...)
	}
	if len(view.Scope) == 0 && !view.ScopeImplicitDefault {
		lines = append(lines, theme.render(theme.Muted, "  none"))
	}
	for _, entry := range view.Scope {
		modeToken := theme.Success
		if strings.EqualFold(entry.Mode, "exclude") {
			modeToken = theme.Warning
		}
		pieces := []summaryPiece{
			{"• ", theme.Accent},
			{sanitizeText(entry.Mode) + " " + sanitizeText(entry.Kind), modeToken},
			{"  ", theme.Muted},
			{sanitizeText(entry.Entry), theme.Text},
		}
		if entry.SetRunID != 0 {
			pieces = append(pieces, summaryPiece{"  (run " + int64Text(entry.SetRunID) + ")", theme.Muted})
		}
		lines = append(lines, summaryWrapped(theme, pieces, width, "  ", "    ")...)
	}
	lines = summarySectionHeader(lines, theme, "Mail findings", "("+intText(len(view.MailFindings))+")")
	if len(view.MailFindings) == 0 {
		lines = append(lines, theme.render(theme.Muted, "  none"))
	}
	for _, finding := range view.MailFindings {
		severityToken := theme.Warning
		lower := strings.ToLower(finding.Severity)
		if strings.Contains(lower, "high") || strings.Contains(lower, "crit") {
			severityToken = theme.Error
		}
		pieces := []summaryPiece{
			{"• ", theme.Accent},
			{"[" + sanitizeText(finding.Severity) + "] ", severityToken},
			{sanitizeText(finding.Protocol) + ": ", theme.Muted},
			{sanitizeText(finding.Detail), theme.Text},
		}
		lines = append(lines, summaryWrapped(theme, pieces, width, "  ", "    ")...)
	}
	lines = summarySectionHeader(lines, theme, "Mail records", "("+intText(len(view.MailRecords))+")")
	if len(view.MailRecords) == 0 {
		lines = append(lines, theme.render(theme.Muted, "  none"))
	}
	for _, record := range view.MailRecords {
		pieces := []summaryPiece{
			{"• ", theme.Accent},
			{sanitizeText(record.Protocol) + " ", accentBold},
			{sanitizeText(record.Key) + ": ", theme.Muted},
			{sanitizeText(record.Value), theme.Text},
		}
		lines = append(lines, summaryWrapped(theme, pieces, width, "  ", "    ")...)
	}
	lines = summarySectionHeader(lines, theme, "Catch-alls", "("+intText(len(view.CatchAll))+")")
	if len(view.CatchAll) == 0 {
		lines = append(lines, theme.render(theme.Muted, "  none"))
	}
	for _, row := range view.CatchAll {
		baseline := "no baseline"
		baselineToken := theme.Warning
		if row.HasBaseline {
			baseline = "baseline"
			baselineToken = theme.Success
		}
		pieces := []summaryPiece{
			{"• ", theme.Accent},
			{sanitizeText(row.Zone), accentBold},
			{"  ", theme.Muted},
			{baseline, baselineToken},
			{"  probes ", theme.Muted},
			{intText(row.ProbesTotal), accentBold},
			{"  wall ", theme.Muted},
			{intText(row.ProbesWall), accentBold},
			{"  matched ", theme.Muted},
			{intText(row.MatchedHosts), accentBold},
		}
		if row.Representative != "" {
			pieces = append(pieces,
				summaryPiece{"  rep ", theme.Muted},
				summaryPiece{sanitizeText(row.Representative), theme.Text})
		}
		lines = append(lines, summaryWrapped(theme, pieces, width, "  ", "    ")...)
	}
	lines = summarySectionHeader(lines, theme, "Cats", "("+intText(len(view.Cats))+")")
	if len(view.Cats) == 0 {
		lines = append(lines, theme.render(theme.Muted, "  none"))
	}
	for _, row := range view.Cats {
		pieces := []summaryPiece{
			{"• ", theme.Accent},
			{sanitizeText(row.Name), accentBold},
			{"  ×", theme.Muted},
			{intText(row.Count), accentBold},
			{"  ", theme.Muted},
			{sanitizeText(row.URL), theme.Text},
		}
		lines = append(lines, summaryWrapped(theme, pieces, width, "  ", "    ")...)
	}
	if view.Truncated {
		m.addWarning("summary truncated by row cap")
	}
	if len(view.DeltaCounts) > 0 {
		lines = summarySectionHeader(lines, theme, "Delta counts", "("+intText(len(view.DeltaCounts))+")")
		deltaMetrics := make([]summaryMetric, 0, len(view.DeltaCounts))
		for _, row := range view.DeltaCounts {
			deltaMetrics = append(deltaMetrics, summaryMetric{sanitizeText(row.Kind), intText(row.Count)})
		}
		lines = append(lines, summaryMetricLines(theme, deltaMetrics, accentBold, width)...)
	}
	return lines
}

type summaryPiece struct {
	text  string
	token ThemeToken
}

type summaryMetric struct {
	label string
	value string
}

func summarySectionHeader(lines []string, theme Theme, title, detail string) []string {
	if len(lines) > 0 {
		lines = append(lines, "")
	}
	head := theme.bold(theme.Accent, "── "+title)
	if detail != "" {
		head += theme.render(theme.Muted, "  "+detail)
	}
	return append(lines, head)
}

func summaryKeyValue(theme Theme, label, value string, labelWidth int, token ThemeToken, width int) []string {
	labelText := padRight(label, labelWidth) + "  "
	continuation := strings.Repeat(" ", 2+labelWidth+2)
	pieces := []summaryPiece{{labelText, theme.Muted}, {value, token}}
	return summaryWrapped(theme, pieces, width, "  ", continuation)
}

func summaryMetricLines(theme Theme, metrics []summaryMetric, valueToken ThemeToken, width int) []string {
	if len(metrics) == 0 {
		return nil
	}
	const indent = "  "
	const separator = "  ·  "
	sepWidth := displayWidth(separator)
	available := width - displayWidth(indent)
	if available < 1 {
		available = 1
	}
	metricWidth := func(metric summaryMetric) int {
		return displayWidth(metric.label) + 1 + displayWidth(metric.value)
	}
	var rows [][]summaryMetric
	var current []summaryMetric
	currentWidth := 0
	for _, metric := range metrics {
		mWidth := metricWidth(metric)
		if len(current) > 0 && currentWidth+sepWidth+mWidth > available {
			rows = append(rows, current)
			current = nil
			currentWidth = 0
		}
		current = append(current, metric)
		currentWidth += mWidth
		if len(current) > 1 {
			currentWidth += sepWidth
		}
	}
	if len(current) > 0 {
		rows = append(rows, current)
	}
	var out []string
	for _, row := range rows {
		pieces := make([]summaryPiece, 0, len(row)*3)
		for i, metric := range row {
			if i > 0 {
				pieces = append(pieces, summaryPiece{separator, theme.Muted})
			}
			pieces = append(pieces,
				summaryPiece{metric.label + " ", theme.Muted},
				summaryPiece{metric.value, valueToken})
		}
		out = append(out, summaryWrapped(theme, pieces, width, indent, "    ")...)
	}
	return out
}

func summaryWrapped(theme Theme, pieces []summaryPiece, width int, prefix, continuation string) []string {
	if width < 1 {
		width = 1
	}
	type pieceSpan struct {
		start int
		end   int
		token ThemeToken
	}
	var plain strings.Builder
	spans := make([]pieceSpan, 0, len(pieces))
	for _, piece := range pieces {
		start := plain.Len()
		plain.WriteString(piece.text)
		spans = append(spans, pieceSpan{start, plain.Len(), piece.token})
	}
	content := plain.String()
	wrapWidth := width - displayWidth(continuation)
	if wrapWidth < 1 {
		wrapWidth = 1
	}
	ranges := wrapSpans(content, wrapWidth)
	out := make([]string, 0, len(ranges))
	for i, r := range ranges {
		var line strings.Builder
		if i == 0 {
			line.WriteString(prefix)
		} else {
			line.WriteString(continuation)
		}
		for _, span := range spans {
			if span.end <= r[0] || span.start >= r[1] {
				continue
			}
			start, end := span.start, span.end
			if start < r[0] {
				start = r[0]
			}
			if end > r[1] {
				end = r[1]
			}
			line.WriteString(theme.render(span.token, content[start:end]))
		}
		out = append(out, line.String())
	}
	return out
}

// wrapStyledLine wraps one plain line to the display width and styles
// every wrapped segment, so long evidence lines continue instead of
// being trimmed with an ellipsis.
func wrapStyledLine(theme Theme, token ThemeToken, line string, width int) []string {
	out := make([]string, 0, 1)
	for _, segment := range wrapDisplay(line, width) {
		out = append(out, theme.render(token, segment))
	}
	return out
}

func (m *App) renderLogsViewBody(layout frameLayout, lines []string) ([]string, []hitRegion) {
	lines, hits := m.renderLogsContent(layout, lines)
	if m.detail.logs.searchEditing {
		return renderSearchOverlay(m.theme, lines, layout.W, layout.H,
			"Search logs", m.detail.logs.searchInput), nil
	}
	return lines, hits
}

func renderSearchOverlay(theme Theme, lines []string, width, height int, title, input string) []string {
	boxW := cardWidth(width)
	searchText := truncateDisplay("Search: "+sanitizeText(input)+"_", boxW-4)
	box := []string{
		cardTopLine(theme, title, boxW),
		cardContentLine(theme, theme.render(theme.Accent, searchText), boxW),
		cardContentLine(theme, theme.render(theme.Muted, "enter apply  esc cancel"), boxW),
		cardBottomLine(theme, boxW),
	}
	start := (height - len(box)) / 2
	if start < 0 {
		start = 0
	}
	for len(lines) < start+len(box) {
		lines = append(lines, "")
	}
	left := (width - boxW) / 2
	if left < 0 {
		left = 0
	}
	for i, boxLine := range box {
		lines[start+i] = overlayCardLine(boxLine, left, boxW, width)
	}
	if len(lines) > height {
		lines = lines[:height]
	}
	return lines
}

func (m *App) renderLogsContent(layout frameLayout, lines []string) ([]string, []hitRegion) {
	theme := m.theme
	logs := &m.detail.logs
	if logs.filter.Query != "" {
		m.addWarning("showing filtered logs for: " + logs.filter.Query)
	}
	state := &logs.allLoad
	if state.status == loadError && state.hasData {
		m.addWarning("stale: " + errorText(state.err))
	}
	if state.status == loadError && !state.hasData {
		m.addError(errorText(state.err))
		return append(lines, theme.render(theme.Muted, "press r to retry")), nil
	}
	if state.status == loadLoading && !state.hasData {
		return append(lines, theme.render(theme.Muted, "loading logs...")), nil
	}
	if logs.paging {
		lines = append(lines, theme.render(theme.Muted, "loading older logs..."))
	}
	if len(logs.allRows) == 0 {
		return append(lines, theme.render(theme.Muted, "no logs match search")), nil
	}
	rows := make([]tableRow, 0, len(logs.allRows))
	for _, event := range logs.allRows {
		rows = append(rows, logEntryRow(event))
	}
	if logs.allHasMore {
		lines = append(lines, theme.render(theme.Muted, "older logs continue below; down loads older"))
	}
	columns, dropped := columnsForSection("logs", rows, layout.W)
	if dropped > 0 {
		m.addWarning("columns hidden: " + intText(dropped))
	}
	height := layout.H - len(lines)
	table := renderTable(theme, "logs", rows, columns, logs.allCursor, logs.allOffset,
		layout.W, height, layout.Y+len(lines))
	lines = append(lines, table.lines...)
	return lines, table.links
}
