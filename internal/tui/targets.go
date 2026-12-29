package tui

import (
	"strconv"
	"strings"
)

// TargetsState is the state of the targets list screen.
type TargetsState struct {
	gen           uint64
	load          loadState[[]TargetRow]
	cursor        int
	offset        int
	filter        string
	filterEditing bool
	filterInput   string
}

func (s TargetsState) visibleRows() []TargetRow {
	rows := s.load.data
	if s.filter == "" {
		return rows
	}
	needle := strings.ToLower(s.filter)
	out := make([]TargetRow, 0, len(rows))
	for _, row := range rows {
		haystack := strings.ToLower(row.Domain + " " + row.State + " " +
			row.StartedAt + " " + row.Error + " " + formatTimestampString(row.StartedAt))
		if strings.Contains(haystack, needle) {
			out = append(out, row)
		}
	}
	return out
}

func buildTargetRows(rows []TargetRow, runningFrame string) []tableRow {
	out := make([]tableRow, 0, len(rows))
	for _, row := range rows {
		started := formatTimestampString(row.StartedAt)
		if row.Error != "" {
			started = sanitizeText(row.Error)
		}
		out = append(out, tableRow{
			"State":   sanitizeText(statusIconGlyph(row.State, runningFrame)),
			"Domain":  sanitizeText(row.Domain),
			"Started": started,
		})
	}
	return out
}

func intText(value int) string {
	return strconv.Itoa(value)
}

func int64Text(value int64) string {
	return strconv.FormatInt(value, 10)
}

func clampCursor(cursor, count int) int {
	if count <= 0 {
		return 0
	}
	if cursor < 0 {
		return 0
	}
	if cursor >= count {
		return count - 1
	}
	return cursor
}
