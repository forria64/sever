package tui

import (
	"strings"

	"charm.land/lipgloss/v2"
	"github.com/rivo/uniseg"
)

const (
	minTerminalWidth  = 90
	minTerminalHeight = 15
)

type rect struct {
	X, Y, W, H int
}

type frameLayout struct {
	TooSmall      bool
	Header        rect
	Divider       rect
	Detail        rect
	DetailDivider rect
	Tabs          rect
	TabDivider    rect
	Body          rect
	FooterDivider rect
	Footer        rect
	AlertDivider  rect
	Alert         rect

	// W, H, and Y are the body width, height, and top line used by
	// body renderers.
	W, H, Y int
}

func computeLayout(width, height int, tabbed bool) frameLayout {
	if width < minTerminalWidth || height < minTerminalHeight {
		return frameLayout{TooSmall: true}
	}
	layout := frameLayout{
		Header:        rect{X: 0, Y: 0, W: width, H: 1},
		Divider:       rect{X: 0, Y: 1, W: width, H: 1},
		FooterDivider: rect{X: 0, Y: height - 4, W: width, H: 1},
		Footer:        rect{X: 0, Y: height - 3, W: width, H: 1},
		AlertDivider:  rect{X: 0, Y: height - 2, W: width, H: 1},
		Alert:         rect{X: 0, Y: height - 1, W: width, H: 1},
	}
	line := 2
	if tabbed {
		layout.Detail = rect{X: 0, Y: line, W: width, H: 1}
		line++
		layout.DetailDivider = rect{X: 0, Y: line, W: width, H: 1}
		line++
		layout.Tabs = rect{X: 0, Y: line, W: width, H: 1}
		line++
		layout.TabDivider = rect{X: 0, Y: line, W: width, H: 1}
		line++
	}
	layout.Body = rect{X: 0, Y: line, W: width, H: height - line - 4}
	layout.W = layout.Body.W
	layout.H = layout.Body.H
	layout.Y = layout.Body.Y
	return layout
}

func padRight(text string, width int) string {
	current := displayWidth(text)
	if current >= width {
		return text
	}
	return text + spaces(width-current)
}

func truncateDisplay(text string, width int) string {
	if width <= 0 {
		return ""
	}
	if displayWidth(text) <= width {
		return text
	}
	if width <= 3 {
		return spaces(width)
	}
	limit := width - 3
	var builder strings.Builder
	used := 0
	styled := false
	hasHyperlink := false
	for i := 0; i < len(text); {
		if text[i] == 0x1b {
			end := skipEscapeSequence(text, i)
			if end <= i {
				end = i + 1
			}
			if strings.HasPrefix(text[i:], "\x1b]8;") {
				hasHyperlink = true
			}
			builder.WriteString(text[i:end])
			styled = true
			i = end
			continue
		}
		cluster, _, _, _ := uniseg.FirstGraphemeClusterInString(text[i:], -1)
		if cluster == "" {
			break
		}
		w := displayWidth(cluster)
		if used+w > limit {
			break
		}
		builder.WriteString(cluster)
		used += w
		i += len(cluster)
	}
	builder.WriteString("...")
	if styled {
		builder.WriteString("\x1b[0m")
		if hasHyperlink {
			builder.WriteString("\x1b]8;;\x1b\\")
		}
	}
	return builder.String()
}

func displayWidth(text string) int {
	return lipgloss.Width(text)
}

func overlayCardLine(card string, left, cardWidth, totalWidth int) string {
	right := totalWidth - left - cardWidth
	if right < 0 {
		right = 0
	}
	return spaces(left) + card + spaces(right)
}

func spaces(count int) string {
	if count <= 0 {
		return ""
	}
	out := make([]byte, count)
	for i := range out {
		out[i] = ' '
	}
	return string(out)
}

// wrapDisplay wraps plain text to the display width, breaking on spaces
// and hard-breaking words wider than the width. Empty text yields one
// empty line so callers can rely on at least one segment.
func wrapDisplay(text string, width int) []string {
	ranges := wrapSpans(text, width)
	out := make([]string, 0, len(ranges))
	for _, r := range ranges {
		out = append(out, text[r[0]:r[1]])
	}
	return out
}

// wrapSpans wraps plain text to the display width and reports the byte
// range [start,end) of each output line's content in the source string,
// so styled segments can be re-applied per wrapped line. Ranges never
// split runes and never include trailing spaces.
func wrapSpans(text string, width int) [][2]int {
	if width < 1 {
		width = 1
	}
	if text == "" {
		return [][2]int{{0, 0}}
	}
	var lines [][2]int
	hardBreak := func(start, end int) {
		pos := start
		for pos < end {
			chunkEnd, chunkWidth := pos, 0
			for chunkEnd < end {
				cluster, _, _, _ := uniseg.FirstGraphemeClusterInString(text[chunkEnd:end], -1)
				if cluster == "" {
					break
				}
				clusterWidth := displayWidth(cluster)
				if chunkWidth+clusterWidth > width && chunkEnd > pos {
					break
				}
				chunkEnd += len(cluster)
				chunkWidth += clusterWidth
			}
			lines = append(lines, [2]int{pos, chunkEnd})
			pos = chunkEnd
		}
	}
	lineStart, lineEnd, used := -1, 0, 0
	flush := func() {
		if lineStart >= 0 {
			lines = append(lines, [2]int{lineStart, lineEnd})
			lineStart, used = -1, 0
		}
	}
	i := 0
	for i < len(text) {
		for i < len(text) && text[i] == ' ' {
			i++
		}
		if i >= len(text) {
			break
		}
		start := i
		for i < len(text) && text[i] != ' ' {
			i++
		}
		wordWidth := displayWidth(text[start:i])
		switch {
		case lineStart < 0 && wordWidth <= width:
			lineStart, lineEnd, used = start, i, wordWidth
		case lineStart < 0:
			hardBreak(start, i)
		case used+1+wordWidth <= width:
			lineEnd = i
			used += 1 + wordWidth
		default:
			flush()
			if wordWidth > width {
				hardBreak(start, i)
			} else {
				lineStart, lineEnd, used = start, i, wordWidth
			}
		}
	}
	flush()
	if len(lines) == 0 {
		lines = append(lines, [2]int{0, 0})
	}
	return lines
}
