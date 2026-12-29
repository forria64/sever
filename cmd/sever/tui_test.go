package main

import (
	"testing"

	"github.com/forria64/sever/internal/config"
)

func TestBuildTUIOptionsCarriesVersionAndTheme(t *testing.T) {
	cfg, err := config.LoadDefault()
	if err != nil {
		t.Fatalf("LoadDefault: %v", err)
	}
	cfg.TUI.Theme = "dark"
	opts := buildTUIOptions(cfg, "11.0.0")
	if opts.Version != "11.0.0" || opts.ThemeMode != "dark" {
		t.Fatalf("options = %+v", opts)
	}
	if opts.Theme.Light.Text.Fg != cfg.Theme.Light.Text.Fg || opts.Theme.Dark.Accent.Fg != cfg.Theme.Dark.Accent.Fg {
		t.Fatalf("options theme = %+v, want config theme %+v", opts.Theme, cfg.Theme)
	}
	if opts.InitialDomain != "" {
		t.Fatalf("local TUI must start on the target list, got %q", opts.InitialDomain)
	}
}

func TestRunRejectsHelpArguments(t *testing.T) {
	if err := run([]string{"help", "extra"}, nil); err == nil {
		t.Fatal("help with extra arguments accepted")
	}
}

func TestRunRejectsTuiArguments(t *testing.T) {
	if err := run([]string{"tui", "example.com"}, nil); err == nil {
		t.Fatal("tui domain argument accepted")
	}
	if err := run([]string{"tui", "--help"}, nil); err == nil {
		t.Fatal("tui flag accepted")
	}
}
