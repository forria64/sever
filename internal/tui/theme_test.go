package tui

import (
	"image/color"
	"math"
	"strings"
	"testing"

	"charm.land/lipgloss/v2"
)

func relativeLuminance(c color.Color) float64 {
	r, g, b, _ := c.RGBA()
	convert := func(value uint32) float64 {
		channel := float64(value) / 65535.0
		if channel <= 0.03928 {
			return channel / 12.92
		}
		return math.Pow((channel+0.055)/1.055, 2.4)
	}
	return 0.2126*convert(r) + 0.7152*convert(g) + 0.0722*convert(b)
}

func contrastRatio(a, b color.Color) float64 {
	la := relativeLuminance(a)
	lb := relativeLuminance(b)
	if la < lb {
		la, lb = lb, la
	}
	return (la + 0.05) / (lb + 0.05)
}

func TestThemeContrastPreventsColorOnlyFailure(t *testing.T) {
	cases := []struct {
		name       string
		dark       bool
		background color.Color
	}{
		{"dark", true, lipgloss.Color("#0d1117")},
		{"light", false, lipgloss.Color("#ffffff")},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			theme := testTheme(test.dark)
			tokens := []struct {
				name  string
				color color.Color
			}{
				{"text", theme.Text.Fg},
				{"muted", theme.Muted.Fg},
				{"success", theme.Success.Fg},
				{"warning", theme.Warning.Fg},
				{"error", theme.Error.Fg},
				{"info", theme.Info.Fg},
				{"accent", theme.Accent.Fg},
				{"link", theme.Link.Fg},
			}
			for _, token := range tokens {
				if ratio := contrastRatio(token.color, test.background); ratio < 4.5 {
					t.Fatalf("%s token %s contrast = %.2f, want >= 4.5", test.name, token.name, ratio)
				}
			}
			for i, paletteColor := range theme.Palette {
				if ratio := contrastRatio(paletteColor.Fg, test.background); ratio < 4.5 {
					t.Fatalf("%s palette[%d] contrast = %.2f, want >= 4.5", test.name, i, ratio)
				}
			}
		})
	}
}

func TestThemeSpecDrivesResolvedColors(t *testing.T) {
	spec := defaultThemeSpec()
	spec.Dark.Accent = ThemeTokenSpec{Fg: "#123456", Bold: true}
	spec.Dark.Palette = []ThemeTokenSpec{{Fg: "#abcdef"}}
	theme := newThemeFromSpec(spec, true)
	if got := theme.Accent.Fg; got == nil {
		t.Fatal("custom accent was not resolved")
	}
	if len(theme.Palette) != 1 {
		t.Fatalf("custom palette length = %d, want 1", len(theme.Palette))
	}
}

func TestStatusColorsAndGlyphsAreDistinct(t *testing.T) {
	theme := testTheme(true)
	states := []string{"running", "completed", "interrupted", "error", "no_runs"}
	type rgba struct{ r, g, b, a uint32 }
	glyphs := map[string]bool{}
	seen := map[rgba]bool{}
	for _, state := range states {
		glyph := statusIconGlyph(state, "")
		if glyph == "" {
			t.Fatalf("status %s has no glyph", state)
		}
		if glyphs[glyph] {
			t.Fatalf("status glyph %q is shared between states", glyph)
		}
		glyphs[glyph] = true
		r, g, b, a := statusColor(theme, state).Fg.RGBA()
		key := rgba{r, g, b, a}
		if seen[key] {
			t.Fatalf("status color for %s duplicates another state", state)
		}
		seen[key] = true
	}
	if got := statusIconGlyph("running", "⠋"); got != "⠋" {
		t.Fatalf("running frame = %q", got)
	}
}

func TestCategoryColorsPinPhases(t *testing.T) {
	theme := testTheme(true)
	phases := []string{"scout", "due-diligence", "capture", "test", "report"}
	distinct := map[ThemeToken]bool{}
	for _, phase := range phases {
		if _, pinned := theme.Categories[phase]; !pinned {
			t.Fatalf("default theme does not pin phase %q", phase)
		}
		distinct[theme.categoryColor(phase)] = true
	}
	if len(distinct) != len(phases) {
		t.Fatalf("pinned phase colors collapsed: %d of %d distinct",
			len(distinct), len(phases))
	}
	// Pinned styles win over the palette: the capture token equals its
	// theme-defined entry, not a hash bucket.
	if theme.categoryColor("capture") != theme.Categories["capture"] {
		t.Fatal("pinned category ignored in favor of hash")
	}
	// Unknown categories still hash into the palette.
	if got := theme.categoryColor("unknown-kind"); got.isZero() {
		t.Fatal("unlisted category must fall back to the palette hash")
	}
}

func TestPlainModeBoldEmitsNoEscapes(t *testing.T) {
	t.Setenv("NO_COLOR", "1")
	theme := testTheme(true)
	if got := theme.bold(theme.Accent, "plain"); strings.Contains(got, "\x1b") {
		t.Fatalf("plain-mode bold emitted escape bytes: %q", got)
	}
}
