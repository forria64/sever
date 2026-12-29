package main

import (
	"testing"

	"github.com/forria64/sever/internal/config"
)

func TestDefaultPlanRequiresExplicitSSHOptIn(t *testing.T) {
	cfg, err := config.LoadDefault()
	if err != nil {
		t.Fatalf("LoadDefault: %v", err)
	}
	mcp, ssh, err := planServices(cfg)
	if err != nil || !mcp || ssh {
		t.Fatalf("default plan mcp=%v ssh=%v err=%v, want MCP on and SSH opt-in off", mcp, ssh, err)
	}
	cfg.TUI.SSHEnabled = true
	mcp, ssh, err = planServices(cfg)
	if err != nil || !mcp || !ssh {
		t.Fatalf("SSH opt-in plan mcp=%v ssh=%v err=%v", mcp, ssh, err)
	}
	cfg.MCP.Enabled = false
	cfg.TUI.SSHEnabled = false
	if _, _, err := planServices(cfg); err == nil {
		t.Fatal("disabled services must fail planning")
	}
}

func TestRunRejectsUnknownCommand(t *testing.T) {
	if err := run([]string{"nope"}, nil); err == nil {
		t.Fatal("unknown command accepted")
	}
}
