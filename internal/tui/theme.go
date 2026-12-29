package tui

import (
	"hash/fnv"
	"image/color"
	"os"

	"charm.land/lipgloss/v2"
)

// ThemeTokenSpec is one resolved style token before color parsing.
type ThemeTokenSpec struct {
	Fg        string
	Bg        string
	Bold      bool
	Italic    bool
	Underline bool
	Faint     bool
	Reverse   bool
}

// ThemeColors holds one background mode's semantic style tokens.
type ThemeColors struct {
	Text    ThemeTokenSpec
	Muted   ThemeTokenSpec
	Accent  ThemeTokenSpec
	Link    ThemeTokenSpec
	Info    ThemeTokenSpec
	Success ThemeTokenSpec
	Warning ThemeTokenSpec
	Error   ThemeTokenSpec
	Palette []ThemeTokenSpec
	// Categories pins explicit styles for category-colored column
	// values; unlisted names fall back to the palette hash.
	Categories map[string]ThemeTokenSpec
}

// ThemeSpec holds the light and dark palettes of one loaded theme.
type ThemeSpec struct {
	Light ThemeColors
	Dark  ThemeColors
}

func tokenSpec(fg string) ThemeTokenSpec {
	return ThemeTokenSpec{Fg: fg}
}

func tokenSpecs(colors ...string) []ThemeTokenSpec {
	out := make([]ThemeTokenSpec, len(colors))
	for i, value := range colors {
		out[i] = tokenSpec(value)
	}
	return out
}

func defaultThemeSpec() ThemeSpec {
	return ThemeSpec{
		Light: ThemeColors{
			Text: tokenSpec("#2f2424"), Muted: tokenSpec("#6b5456"),
			Accent: tokenSpec("#b84b00"), Link: ThemeTokenSpec{Fg: "#b03060", Underline: true},
			Info: tokenSpec("#9a3f6b"), Success: tokenSpec("#4f6b10"),
			Warning: tokenSpec("#8a5a00"), Error: tokenSpec("#b3261e"),
			Palette: tokenSpecs(
				"#9f2f2f", "#4f6b10", "#7a5c00", "#2f5f6f",
				"#7b3f6e", "#2f6f4f", "#6b5540", "#5a4478",
			),
			Categories: map[string]ThemeTokenSpec{
				"scout": tokenSpec("#9a3f6b"), "due-diligence": tokenSpec("#2f5f6f"),
				"capture": tokenSpec("#4f6b10"), "test": tokenSpec("#8a5a00"),
				"report": tokenSpec("#7b3f6e"),
			},
		},
		Dark: ThemeColors{
			Text: tokenSpec("#eccacc"), Muted: tokenSpec("#d4a8aa"),
			Accent: tokenSpec("#ff7001"), Link: ThemeTokenSpec{Fg: "#ffa5a3", Underline: true},
			Info: tokenSpec("#f79492"), Success: tokenSpec("#a9b665"),
			Warning: tokenSpec("#f0c040"), Error: tokenSpec("#ff5f5f"),
			Palette: tokenSpecs(
				"#fb4934", "#b8bb26", "#fabd2f", "#83a598",
				"#d3869b", "#8ec07c", "#d5c4a1", "#b08aa8",
			),
			Categories: map[string]ThemeTokenSpec{
				"scout": tokenSpec("#f79492"), "due-diligence": tokenSpec("#83a598"),
				"capture": tokenSpec("#b8bb26"), "test": tokenSpec("#fabd2f"),
				"report": tokenSpec("#d3869b"),
			},
		},
	}
}

// Resolved fills missing mode palettes from the embedded default theme.
func (s ThemeSpec) Resolved() ThemeSpec {
	fallback := defaultThemeSpec()
	if themeColorsEmpty(s.Light) {
		s.Light = fallback.Light
	}
	if themeColorsEmpty(s.Dark) {
		s.Dark = fallback.Dark
	}
	return s
}

func themeColorsEmpty(colors ThemeColors) bool {
	return colors.Text == (ThemeTokenSpec{}) && colors.Muted == (ThemeTokenSpec{}) &&
		colors.Accent == (ThemeTokenSpec{}) && colors.Link == (ThemeTokenSpec{}) &&
		colors.Info == (ThemeTokenSpec{}) && colors.Success == (ThemeTokenSpec{}) &&
		colors.Warning == (ThemeTokenSpec{}) && colors.Error == (ThemeTokenSpec{}) &&
		len(colors.Palette) == 0 && len(colors.Categories) == 0
}

// ThemeToken is one resolved styled token.
type ThemeToken struct {
	Fg        color.Color
	Bg        color.Color
	Bold      bool
	Italic    bool
	Underline bool
	Faint     bool
	Reverse   bool
}

func (t ThemeToken) isZero() bool {
	return t.Fg == nil && t.Bg == nil && !t.Bold && !t.Italic &&
		!t.Underline && !t.Faint && !t.Reverse
}

// Theme holds the resolved semantic style tokens for one background.
type Theme struct {
	Dark bool

	Text    ThemeToken
	Muted   ThemeToken
	Success ThemeToken
	Warning ThemeToken
	Error   ThemeToken
	Info    ThemeToken
	Accent  ThemeToken
	Link    ThemeToken
	Palette []ThemeToken
	// Categories maps theme-pinned category names (log phases, kinds,
	// stages) to resolved tokens.
	Categories map[string]ThemeToken
	plain      bool
}

func resolveToken(spec ThemeTokenSpec) ThemeToken {
	token := ThemeToken{
		Bold: spec.Bold, Italic: spec.Italic, Underline: spec.Underline,
		Faint: spec.Faint, Reverse: spec.Reverse,
	}
	if spec.Fg != "" {
		token.Fg = lipgloss.Color(spec.Fg)
	}
	if spec.Bg != "" {
		token.Bg = lipgloss.Color(spec.Bg)
	}
	return token
}

// newThemeFromSpec resolves one mode from the loaded theme palette.
func newThemeFromSpec(spec ThemeSpec, dark bool) Theme {
	theme := Theme{Dark: dark, plain: plainMode()}
	spec = spec.Resolved()
	colors := spec.Light
	if dark {
		colors = spec.Dark
	}
	theme.Text = resolveToken(colors.Text)
	theme.Muted = resolveToken(colors.Muted)
	theme.Success = resolveToken(colors.Success)
	theme.Warning = resolveToken(colors.Warning)
	theme.Error = resolveToken(colors.Error)
	theme.Info = resolveToken(colors.Info)
	theme.Accent = resolveToken(colors.Accent)
	theme.Link = resolveToken(colors.Link)
	theme.Palette = make([]ThemeToken, len(colors.Palette))
	for i, value := range colors.Palette {
		theme.Palette[i] = resolveToken(value)
	}
	if len(colors.Categories) > 0 {
		theme.Categories = make(map[string]ThemeToken, len(colors.Categories))
		for name, value := range colors.Categories {
			theme.Categories[name] = resolveToken(value)
		}
	}
	return theme
}

func (t Theme) style(c ThemeToken) lipgloss.Style {
	style := lipgloss.NewStyle()
	if t.plain {
		return style
	}
	if c.Fg != nil {
		style = style.Foreground(c.Fg)
	}
	if c.Bg != nil {
		style = style.Background(c.Bg)
	}
	if c.Bold {
		style = style.Bold(true)
	}
	if c.Italic {
		style = style.Italic(true)
	}
	if c.Underline {
		style = style.Underline(true)
	}
	if c.Faint {
		style = style.Faint(true)
	}
	if c.Reverse {
		style = style.Reverse(true)
	}
	return style
}

func (t Theme) render(c ThemeToken, text string) string {
	return t.style(c).Render(text)
}

func (t Theme) bold(c ThemeToken, text string) string {
	if t.plain {
		return text
	}
	return t.style(c).Bold(true).Render(text)
}

func (t Theme) hyperlink(c ThemeToken, url, label, id string) string {
	if t.plain {
		return label
	}
	return t.style(c).Hyperlink(url, "id="+id).Render(label)
}

// plainMode reports whether the terminal requires byte-clean plain text.
func plainMode() bool {
	return os.Getenv("NO_COLOR") != "" || os.Getenv("TERM") == "dumb"
}

func (t Theme) categoryColor(name string) ThemeToken {
	// Theme-pinned categories win: the default theme pins the log
	// phases so each renders an intentional color.
	if token, ok := t.Categories[name]; ok {
		return token
	}
	if len(t.Palette) == 0 {
		return ThemeToken{}
	}
	// FNV-1a over the name bytes spreads unlisted categories more evenly
	// than a rune sum, which collides whenever sums align modulo the
	// palette size.
	hash := fnv.New32a()
	_, _ = hash.Write([]byte(name))
	return t.Palette[int(hash.Sum32())%len(t.Palette)]
}

// stateBadge returns a glyph and word badge for a run or target state.
func stateGlyph(state string) string {
	switch state {
	case "running":
		return "●"
	case "completed":
		return "✓"
	case "interrupted":
		return "~"
	case "error":
		return "✗"
	case "no_runs":
		return "·"
	default:
		return "?"
	}
}

func statusColor(t Theme, state string) ThemeToken {
	switch state {
	case "running":
		return t.Info
	case "completed":
		return t.Success
	case "interrupted":
		return t.Warning
	case "error":
		return t.Error
	default:
		return t.Muted
	}
}

func statusIconGlyph(state, runningFrame string) string {
	if state == "running" && runningFrame != "" {
		return runningFrame
	}
	return stateGlyph(state)
}

func stateBadge(t Theme, state string) string {
	return t.bold(statusColor(t, state), statusIconGlyph(state, "")+" "+state)
}

func statusBadgeWithFrame(t Theme, state, runningFrame string) string {
	return t.bold(statusColor(t, state), statusIconGlyph(state, runningFrame)+" "+state)
}
