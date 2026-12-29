package main

import (
	"fmt"
	"log/slog"

	tea "charm.land/bubbletea/v2"

	"github.com/forria64/sever/internal/config"
	"github.com/forria64/sever/internal/query"
	"github.com/forria64/sever/internal/tui"
)

func buildTUIOptions(cfg *config.Config, version string) tui.Options {
	return tui.Options{
		Version:   version,
		ThemeMode: cfg.TUI.Theme,
		Theme:     tuiThemeSpec(cfg.Theme),
	}
}

func tuiThemeSpec(theme config.ThemeFile) tui.ThemeSpec {
	convertToken := func(style config.ThemeStyle) tui.ThemeTokenSpec {
		return tui.ThemeTokenSpec{
			Fg: style.Fg, Bg: style.Bg, Bold: style.Bold, Italic: style.Italic,
			Underline: style.Underline, Faint: style.Faint, Reverse: style.Reverse,
		}
	}
	convert := func(colors config.ThemeColors) tui.ThemeColors {
		palette := make([]tui.ThemeTokenSpec, len(colors.Palette))
		for i, style := range colors.Palette {
			palette[i] = convertToken(style)
		}
		categories := make(map[string]tui.ThemeTokenSpec, len(colors.Categories))
		for name, style := range colors.Categories {
			categories[name] = convertToken(style)
		}
		return tui.ThemeColors{
			Text: convertToken(colors.Text), Muted: convertToken(colors.Muted),
			Accent: convertToken(colors.Accent), Link: convertToken(colors.Link),
			Info: convertToken(colors.Info), Success: convertToken(colors.Success),
			Warning: convertToken(colors.Warning), Error: convertToken(colors.Error),
			Palette: palette, Categories: categories,
		}
	}
	return tui.ThemeSpec{Light: convert(theme.Light), Dark: convert(theme.Dark)}
}

func runLocalTUI(logger *slog.Logger) error {
	boot, err := bootstrap()
	if err != nil {
		return err
	}
	reader := query.New(boot.targetStore, query.OptionsFromConfig(boot.cfg))
	svc := tui.NewService(boot.targetStore, reader)
	defer func() {
		if closeErr := svc.Close(); closeErr != nil {
			logger.Warn("closing TUI service", "error", closeErr)
		}
	}()
	opts := buildTUIOptions(boot.cfg, version)
	logger.Info("sever ready", "targets_dir", boot.paths.TargetsDir, "mode", "tui")
	program := tea.NewProgram(tui.NewModel(svc, opts))
	if _, err := program.Run(); err != nil {
		return fmt.Errorf("running TUI: %w", err)
	}
	return nil
}
