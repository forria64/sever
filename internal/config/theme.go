package config

import (
	_ "embed"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/BurntSushi/toml"
)

//go:embed default_theme.toml
var defaultThemeTOML string

const themeSchemaVersion = 1

var (
	themeNamePattern  = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]*$`)
	themeColorPattern = regexp.MustCompile(`^#(?:[0-9a-fA-F]{3}|[0-9a-fA-F]{6})$`)
)

// ThemeStyle is one styled token: a foreground color with optional
// background color and text attributes. TOML accepts either a color
// string shorthand or a table with fg/bg/bold/italic/underline/faint/reverse.
type ThemeStyle struct {
	Fg        string
	Bg        string
	Bold      bool
	Italic    bool
	Underline bool
	Faint     bool
	Reverse   bool
}

func (s *ThemeStyle) UnmarshalTOML(value any) error {
	switch typed := value.(type) {
	case string:
		// A color string replaces the whole token, including any
		// attributes inherited from an earlier layer.
		*s = ThemeStyle{Fg: typed}
		return nil
	case map[string]any:
		for key, raw := range typed {
			switch key {
			case "fg", "bg":
				text, ok := raw.(string)
				if !ok {
					return fmt.Errorf("theme style %s must be a string", key)
				}
				if key == "fg" {
					s.Fg = text
				} else {
					s.Bg = text
				}
			case "bold", "italic", "underline", "faint", "reverse":
				flag, ok := raw.(bool)
				if !ok {
					return fmt.Errorf("theme style %s must be a boolean", key)
				}
				switch key {
				case "bold":
					s.Bold = flag
				case "italic":
					s.Italic = flag
				case "underline":
					s.Underline = flag
				case "faint":
					s.Faint = flag
				case "reverse":
					s.Reverse = flag
				}
			default:
				return fmt.Errorf("unknown theme style key %q", key)
			}
		}
		return nil
	default:
		return fmt.Errorf("theme style must be a color string or table, got %T", value)
	}
}

// ThemeColors holds one background mode's semantic style tokens.
type ThemeColors struct {
	Text    ThemeStyle   `toml:"text"`
	Muted   ThemeStyle   `toml:"muted"`
	Accent  ThemeStyle   `toml:"accent"`
	Link    ThemeStyle   `toml:"link"`
	Info    ThemeStyle   `toml:"info"`
	Success ThemeStyle   `toml:"success"`
	Warning ThemeStyle   `toml:"warning"`
	Error   ThemeStyle   `toml:"error"`
	Palette []ThemeStyle `toml:"palette"`
	// Categories pins explicit styles for category-colored column values
	// (log phases, kinds, stages). Unlisted names fall back to the
	// palette hash.
	Categories map[string]ThemeStyle `toml:"categories"`
}

// ThemeFile is one resolved TUI theme with both background modes.
type ThemeFile struct {
	SchemaVersion int         `toml:"schema_version"`
	Name          string      `toml:"name"`
	Light         ThemeColors `toml:"light"`
	Dark          ThemeColors `toml:"dark"`
}

// ThemesDir returns the theme tree under a config directory.
func ThemesDir(configDir string) string {
	return filepath.Join(configDir, "themes")
}

// DefaultTheme decodes and validates the embedded default theme.
func DefaultTheme() (ThemeFile, error) {
	var theme ThemeFile
	if err := decodeThemeTOML(defaultThemeTOML, &theme, "embedded default theme"); err != nil {
		return ThemeFile{}, err
	}
	if err := validateTheme(theme, "default"); err != nil {
		return ThemeFile{}, err
	}
	return theme, nil
}

// LoadTheme resolves one theme from config/themes/<name>.toml plus
// lexicographically sorted overlay files under config/themes/<name>/.
// The embedded default theme seeds the starting values and the selected
// theme's base file must declare "name" equal to the selected theme
// name, so after resolution theme.Name always matches name. Later layers
// decode on top with TOML merge rules: scalars replace, arrays replace
// wholesale, and the categories map merges per category key (an overlay
// can add or override one category without restating the rest). Unknown
// keys fail startup.
func LoadTheme(configDir, name string) (ThemeFile, error) {
	if !themeNamePattern.MatchString(name) {
		return ThemeFile{}, fmt.Errorf("tui.theme_name %q is not a valid theme name", name)
	}
	themesDir := ThemesDir(configDir)
	root, err := os.OpenRoot(themesDir)
	if err != nil {
		return ThemeFile{}, fmt.Errorf("opening %s: %w", themesDir, err)
	}
	defer func() { _ = root.Close() }()

	var theme ThemeFile
	if err := decodeThemeTOML(defaultThemeTOML, &theme, "embedded default theme"); err != nil {
		return ThemeFile{}, err
	}
	baseName := name + ".toml"
	basePath := filepath.Join(themesDir, baseName)
	if _, err := root.Stat(baseName); err != nil {
		return ThemeFile{}, fmt.Errorf("reading %s: %w", basePath, err)
	}
	baseContent, err := root.ReadFile(baseName)
	if err != nil {
		return ThemeFile{}, fmt.Errorf("reading %s: %w", basePath, err)
	}
	if err := decodeThemeContent(string(baseContent), basePath, &theme); err != nil {
		return ThemeFile{}, err
	}
	overlayDir := filepath.Join(themesDir, name)
	overlayHandle, err := root.Open(name)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return ThemeFile{}, fmt.Errorf("reading %s: %w", overlayDir, err)
	}
	var overlays []string
	if err == nil {
		entries, readErr := overlayHandle.ReadDir(-1)
		closeErr := overlayHandle.Close()
		if readErr != nil {
			return ThemeFile{}, fmt.Errorf("reading %s: %w", overlayDir, readErr)
		}
		if closeErr != nil {
			return ThemeFile{}, fmt.Errorf("closing %s: %w", overlayDir, closeErr)
		}
		for _, entry := range entries {
			if entry.IsDir() || filepath.Ext(entry.Name()) != ".toml" {
				continue
			}
			overlays = append(overlays, filepath.Join(name, entry.Name()))
		}
	}
	sort.Strings(overlays)
	for _, rel := range overlays {
		path := filepath.Join(themesDir, rel)
		content, err := root.ReadFile(rel)
		if err != nil {
			return ThemeFile{}, fmt.Errorf("reading %s: %w", path, err)
		}
		if err := decodeThemeContent(string(content), path, &theme); err != nil {
			return ThemeFile{}, err
		}
	}
	if err := validateTheme(theme, name); err != nil {
		return ThemeFile{}, err
	}
	return theme, nil
}

func decodeThemeTOML(content string, theme *ThemeFile, label string) error {
	return decodeThemeContent(content, label, theme)
}

func decodeThemeContent(content, label string, theme *ThemeFile) error {
	previous := map[string]map[string]ThemeStyle{
		"light": cloneCategoryStyles(theme.Light.Categories),
		"dark":  cloneCategoryStyles(theme.Dark.Categories),
	}
	var raw map[string]any
	if _, err := toml.Decode(content, &raw); err != nil {
		return fmt.Errorf("decoding %s: %w", label, err)
	}
	metadata, err := toml.Decode(content, theme)
	if err != nil {
		return fmt.Errorf("decoding %s: %w", label, err)
	}
	if err := strictThemeCheck(metadata); err != nil {
		return fmt.Errorf("%s: %w", label, err)
	}
	mergeThemeCategoryStyles(theme, raw, previous)
	return nil
}

func cloneCategoryStyles(in map[string]ThemeStyle) map[string]ThemeStyle {
	out := make(map[string]ThemeStyle, len(in))
	for name, style := range in {
		out[name] = style
	}
	return out
}

func mergeThemeCategoryStyles(theme *ThemeFile, raw map[string]any, previous map[string]map[string]ThemeStyle) {
	for _, mode := range []string{"light", "dark"} {
		modeRaw, ok := raw[mode].(map[string]any)
		if !ok {
			continue
		}
		catsRaw, ok := modeRaw["categories"].(map[string]any)
		if !ok {
			continue
		}
		target := &theme.Light
		if mode == "dark" {
			target = &theme.Dark
		}
		for name, value := range catsRaw {
			styleRaw, ok := value.(map[string]any)
			if !ok {
				continue
			}
			prior, ok := previous[mode][name]
			if !ok {
				continue
			}
			merged := prior
			if err := merged.UnmarshalTOML(styleRaw); err != nil {
				continue
			}
			if target.Categories == nil {
				target.Categories = map[string]ThemeStyle{}
			}
			target.Categories[name] = merged
		}
	}
}

func strictThemeCheck(metadata toml.MetaData) error {
	undecoded := metadata.Undecoded()
	if len(undecoded) == 0 {
		return nil
	}
	keys := make([]string, 0, len(undecoded))
	for _, key := range undecoded {
		keys = append(keys, strings.Join(key, "."))
	}
	return fmt.Errorf("unknown theme keys: %s", strings.Join(keys, ", "))
}

// validateTheme checks structure and color syntax only: palette contrast
// ratios are not computed, so operators keep foreground and background
// pairs readable in both modes.
func validateTheme(theme ThemeFile, name string) error {
	if theme.SchemaVersion != themeSchemaVersion {
		return fmt.Errorf("theme schema_version must be %d, got %d",
			themeSchemaVersion, theme.SchemaVersion)
	}
	if theme.Name != name {
		return fmt.Errorf("theme name %q does not match selected theme %q", theme.Name, name)
	}
	for mode, colors := range map[string]ThemeColors{"light": theme.Light, "dark": theme.Dark} {
		for key, style := range map[string]ThemeStyle{
			"text": colors.Text, "muted": colors.Muted, "accent": colors.Accent,
			"link": colors.Link, "info": colors.Info, "success": colors.Success,
			"warning": colors.Warning, "error": colors.Error,
		} {
			if err := validateThemeStyle(mode+"."+key, style, true); err != nil {
				return err
			}
		}
		if len(colors.Palette) == 0 {
			return fmt.Errorf("theme %s.palette must not be empty", mode)
		}
		for i, style := range colors.Palette {
			if err := validateThemeStyle(fmt.Sprintf("%s.palette[%d]", mode, i), style, true); err != nil {
				return err
			}
		}
		for name, style := range colors.Categories {
			if strings.TrimSpace(name) == "" {
				return fmt.Errorf("theme %s.categories has an empty name", mode)
			}
			if err := validateThemeStyle(fmt.Sprintf("%s.categories.%s", mode, name), style, true); err != nil {
				return err
			}
		}
	}
	return nil
}

func validateThemeStyle(name string, style ThemeStyle, requireFg bool) error {
	if requireFg && style.Fg == "" {
		return fmt.Errorf("theme %s.fg is required", name)
	}
	if style.Fg != "" && !themeColorPattern.MatchString(style.Fg) {
		return fmt.Errorf("theme %s.fg must be #rgb or #rrggbb, got %q", name, style.Fg)
	}
	if style.Bg != "" && !themeColorPattern.MatchString(style.Bg) {
		return fmt.Errorf("theme %s.bg must be #rgb or #rrggbb, got %q", name, style.Bg)
	}
	return nil
}
