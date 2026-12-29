package tui

import (
	"strconv"
	"strings"

	"github.com/forria64/sever/internal/query"
)

type tableRender struct {
	lines []string
	links []hitRegion
}

func renderTable(
	theme Theme, section string, rows []tableRow, columns []columnSpec,
	cursor, offset, width, height, topY int,
) tableRender {
	return renderTableDeltas(theme, section, rows, columns, cursor, offset, width, height, topY, nil)
}

func renderTableDeltas(
	theme Theme, section string, rows []tableRow, columns []columnSpec,
	cursor, offset, width, height, topY int, deltas []query.DeltaClass,
) tableRender {
	if len(columns) == 0 || height < 3 || len(rows) == 0 {
		return tableRender{}
	}
	if cursor < 0 {
		cursor = 0
	}
	if cursor >= len(rows) {
		cursor = len(rows) - 1
	}
	visible := height - 2
	start := offset
	if start < 0 {
		start = 0
	}
	if cursor < start {
		start = cursor
	}
	if cursor >= start+visible {
		start = cursor - visible + 1
	}
	maxStart := len(rows) - visible
	if maxStart < 0 {
		maxStart = 0
	}
	if start > maxStart {
		start = maxStart
	}
	end := start + visible
	if end > len(rows) {
		end = len(rows)
	}

	render := tableRender{}
	header := "  "
	for i, column := range columns {
		if i > 0 && !columns[i-1].Bare && !column.Bare {
			header += " | "
		}
		if column.Bare {
			header += spaces(column.Width)
			continue
		}
		header += padRight(truncateDisplay(column.Title, column.Width), column.Width)
	}
	render.lines = append(render.lines, theme.bold(theme.Accent, header))
	sepWidth := tableWidth(columns) + 2
	if sepWidth > width {
		sepWidth = width
	}
	render.lines = append(render.lines,
		theme.render(theme.Muted, strings.Repeat("-", maxInt(0, sepWidth))))

	for rowIndex := start; rowIndex < end; rowIndex++ {
		row := rows[rowIndex]
		rowY := topY + 2 + (rowIndex - start)
		delta := query.DeltaNone
		if rowIndex < len(deltas) {
			delta = deltas[rowIndex]
		}
		prefix := "  "
		switch delta {
		case query.DeltaNew:
			prefix = "+ "
		case query.DeltaChanged:
			prefix = "~ "
		case query.DeltaNone:
		}
		if rowIndex == cursor {
			switch delta {
			case query.DeltaNew:
				prefix = ">+"
			case query.DeltaChanged:
				prefix = ">~"
			default:
				prefix = "> "
			}
		}
		var line strings.Builder
		if rowIndex == cursor {
			line.WriteString(theme.bold(theme.Accent, prefix))
		} else {
			line.WriteString(prefix)
		}
		columnStart := 2
		for i, column := range columns {
			if i > 0 && !columns[i-1].Bare && !column.Bare {
				color := theme.Muted
				if rowIndex == cursor {
					color = theme.Accent
				}
				line.WriteString(theme.render(color, " | "))
				columnStart += 3
			}
			raw := sanitizeText(row[column.Key])
			label := padRight(truncateDisplay(raw, column.Width), column.Width)
			if safe, ok := safeURL(strings.TrimSpace(raw)); ok {
				id := linkID(section, strconv.Itoa(rowIndex), column.Key, safe)
				color := theme.Link
				if rowIndex == cursor {
					color = theme.Accent
				}
				line.WriteString(theme.hyperlink(color, safe, label, id))
				render.links = append(render.links, hitRegion{
					X: columnStart, Y: rowY, W: column.Width, Action: hitLink, URL: safe,
				})
			} else if rowIndex == cursor {
				line.WriteString(theme.bold(theme.Accent, label))
			} else if delta != query.DeltaNone && delta != "" {
				line.WriteString(theme.bold(deltaColor(theme, delta), label))
			} else {
				line.WriteString(styleTableCell(theme, column.Key, raw, label, i))
			}
			columnStart += column.Width
		}
		render.lines = append(render.lines, line.String())
	}
	return render
}

func styleTableCell(theme Theme, key, raw, padded string, columnIndex int) string {
	token := colorForKey(theme, key, raw)
	if token.isZero() {
		if columnIndex == 0 {
			return theme.bold(theme.Text, padded)
		}
		return theme.render(theme.Text, padded)
	}
	return theme.bold(token, padded)
}

func colorForKey(theme Theme, key, value string) ThemeToken {
	switch strings.ToLower(key) {
	case "state":
		switch {
		case strings.ContainsAny(value, "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏●"), strings.Contains(value, "running"):
			return theme.Info
		case strings.Contains(value, "✓"), strings.Contains(value, "completed"):
			return theme.Success
		case strings.Contains(value, "~"), strings.Contains(value, "interrupted"):
			return theme.Warning
		case strings.Contains(value, "✗"), strings.Contains(value, "error"):
			return theme.Error
		default:
			return theme.Muted
		}
	case "level":
		switch {
		case strings.Contains(value, "error"):
			return theme.Error
		case strings.Contains(value, "warn"):
			return theme.Warning
		case strings.Contains(value, "info"):
			return theme.Info
		default:
			return theme.Muted
		}
	case "source":
		switch {
		case strings.EqualFold(value, "server"):
			return theme.Info
		case strings.EqualFold(value, "agent"):
			return theme.Accent
		default:
			return theme.Muted
		}
	case "phase":
		if value == "" {
			return theme.Muted
		}
		return theme.categoryColor(value)
	case "scope":
		switch {
		case strings.Contains(value, "out-of-scope"):
			return theme.Error
		case strings.Contains(value, "in-scope"):
			return theme.Success
		case strings.Contains(value, "passive"):
			return theme.Info
		default:
			return theme.Muted
		}
	case "stage", "kind", "severity":
		if value == "" || value == "-" {
			return theme.Muted
		}
		return theme.categoryColor(value)
	default:
		return ThemeToken{}
	}
}
