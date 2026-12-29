package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadThemeBaseAndLexicographicOverlays(t *testing.T) {
	dir := t.TempDir()
	themesDir := ThemesDir(dir)
	if err := os.MkdirAll(filepath.Join(themesDir, "custom"), 0o755); err != nil {
		t.Fatal(err)
	}
	base := strings.Replace(defaultThemeTOML, `name = "default"`, `name = "custom"`, 1)
	if err := os.WriteFile(filepath.Join(themesDir, "custom.toml"), []byte(base), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(themesDir, "custom", "10-first.toml"),
		[]byte("[dark]\naccent = \"#112233\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(themesDir, "custom", "20-second.toml"),
		[]byte("[dark]\naccent = \"#445566\"\nwarning = \"#778899\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	theme, err := LoadTheme(dir, "custom")
	if err != nil {
		t.Fatalf("LoadTheme: %v", err)
	}
	if theme.Dark.Accent.Fg != "#445566" || theme.Dark.Warning.Fg != "#778899" {
		t.Fatalf("overlay merge wrong: %+v", theme.Dark)
	}
	defaultTheme, err := DefaultTheme()
	if err != nil {
		t.Fatalf("DefaultTheme: %v", err)
	}
	if theme.Dark.Text.Fg != defaultTheme.Dark.Text.Fg ||
		theme.Light.Accent.Fg != defaultTheme.Light.Accent.Fg ||
		len(theme.Dark.Palette) != len(defaultTheme.Dark.Palette) {
		t.Fatalf("omitted keys did not retain base values: %+v", theme)
	}
}

func TestLoadThemeRejectsUnknownKeyAndBadName(t *testing.T) {
	dir := writeConfigDir(t, defaultConfigTOML)
	overlayDir := filepath.Join(ThemesDir(dir), "default")
	if err := os.MkdirAll(overlayDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(overlayDir, "bad.toml"),
		[]byte("[dark]\nnot_a_theme_key = \"#000000\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadTheme(dir, "default"); err == nil ||
		!strings.Contains(err.Error(), "unknown theme keys") {
		t.Fatalf("unknown theme key error = %v", err)
	}
	if _, err := LoadTheme(dir, "../escape"); err == nil {
		t.Fatal("unsafe theme name accepted")
	}
}

func TestLoadCarriesSelectedTheme(t *testing.T) {
	dir := writeConfigDir(t, strings.Replace(defaultConfigTOML,
		`theme_name = "default"`, `theme_name = "custom"`, 1))
	themesDir := ThemesDir(dir)
	if err := os.MkdirAll(filepath.Join(themesDir, "custom"), 0o755); err != nil {
		t.Fatal(err)
	}
	base := strings.Replace(defaultThemeTOML, `name = "default"`, `name = "custom"`, 1)
	if err := os.WriteFile(filepath.Join(themesDir, "custom.toml"), []byte(base), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(themesDir, "custom", "theme.toml"),
		[]byte("[light]\naccent = \"#123456\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(dir)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Theme.Light.Accent.Fg != "#123456" || cfg.Theme.Name != "custom" {
		t.Fatalf("selected theme not loaded: %+v", cfg.Theme)
	}
}

func TestLoadThemeStringShorthandReplacesInheritedAttributes(t *testing.T) {
	dir := t.TempDir()
	themesDir := ThemesDir(dir)
	if err := os.MkdirAll(filepath.Join(themesDir, "shorthand"), 0o755); err != nil {
		t.Fatal(err)
	}
	base := strings.Replace(defaultThemeTOML, `name = "default"`, `name = "shorthand"`, 1)
	if err := os.WriteFile(filepath.Join(themesDir, "shorthand.toml"), []byte(base), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(themesDir, "shorthand", "10-style.toml"),
		[]byte("[dark.accent]\nfg = \"#112233\"\nbold = true\nitalic = true\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(themesDir, "shorthand", "20-string.toml"),
		[]byte("[dark]\naccent = \"#445566\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	theme, err := LoadTheme(dir, "shorthand")
	if err != nil {
		t.Fatalf("LoadTheme: %v", err)
	}
	accent := theme.Dark.Accent
	if accent.Fg != "#445566" || accent.Bold || accent.Italic || accent.Bg != "" {
		t.Fatalf("string shorthand kept inherited attributes: %+v", accent)
	}
}

func TestThemeDecodeRejectsBadShapes(t *testing.T) {
	tests := []struct {
		name     string
		override string
		want     string
	}{
		{"bad color", "[dark]\naccent = \"blue\"\n", "#rgb"},
		{"bad bool", "[dark.accent]\nbold = \"yes\"\n", "boolean"},
		{"bad type", "[dark]\naccent = 42\n", "string or table"},
		{"unknown style key", "[dark.accent]\nshadow = true\n", "shadow"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			themesDir := ThemesDir(dir)
			if err := os.MkdirAll(filepath.Join(themesDir, "bad"), 0o755); err != nil {
				t.Fatal(err)
			}
			base := strings.Replace(defaultThemeTOML, `name = "default"`, `name = "bad"`, 1)
			if err := os.WriteFile(filepath.Join(themesDir, "bad.toml"), []byte(base), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(themesDir, "bad", "override.toml"),
				[]byte(test.override), 0o644); err != nil {
				t.Fatal(err)
			}
			if _, err := LoadTheme(dir, "bad"); err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("want error containing %q, got %v", test.want, err)
			}
		})
	}
	err := validateThemeStyle("direct", ThemeStyle{}, true)
	if err == nil || !strings.Contains(err.Error(), "fg is required") {
		t.Fatalf("direct missing fg validation = %v", err)
	}
}

func TestLoadThemeStyleTablesAndOverlayAttributes(t *testing.T) {
	dir := t.TempDir()
	themesDir := ThemesDir(dir)
	if err := os.MkdirAll(filepath.Join(themesDir, "styled"), 0o755); err != nil {
		t.Fatal(err)
	}
	defaultTheme, err := DefaultTheme()
	if err != nil {
		t.Fatalf("DefaultTheme: %v", err)
	}
	base := strings.Replace(defaultThemeTOML, `name = "default"`, `name = "styled"`, 1)
	base = strings.Replace(base, `accent = "`+defaultTheme.Dark.Accent.Fg+`"`,
		`accent = { fg = "#112233", bold = true, italic = true }`, 1)
	if err := os.WriteFile(filepath.Join(themesDir, "styled.toml"), []byte(base), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(themesDir, "styled", "override.toml"),
		[]byte("[dark.accent]\nbg = \"#000000\"\nunderline = true\n"+
			"[dark.categories]\nscout = { bg = \"#000000\", bold = true }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	theme, err := LoadTheme(dir, "styled")
	if err != nil {
		t.Fatalf("LoadTheme: %v", err)
	}
	accent := theme.Dark.Accent
	if accent.Fg != "#112233" || accent.Bg != "#000000" || !accent.Bold ||
		!accent.Italic || !accent.Underline {
		t.Fatalf("style token merge wrong: %+v", accent)
	}
	scout := theme.Dark.Categories["scout"]
	if scout.Fg != defaultTheme.Dark.Categories["scout"].Fg || scout.Bg != "#000000" || !scout.Bold {
		t.Fatalf("category style merge wrong: %+v", scout)
	}
}
