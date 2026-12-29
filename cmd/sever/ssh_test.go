package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/forria64/sever/internal/config"
)

func TestResolveHostKeyPathRejectsUnsafePaths(t *testing.T) {
	dataDir := t.TempDir()
	path, err := resolveHostKeyPath(dataDir, "")
	if err != nil || path != filepath.Join(dataDir, "ssh_host_ed25519") {
		t.Fatalf("default key path = %q, %v", path, err)
	}
	abs := filepath.Join(t.TempDir(), "custom_host_key")
	if path, err := resolveHostKeyPath(dataDir, abs); err != nil || path != abs {
		t.Fatalf("absolute key path = %q, %v", path, err)
	}
	for _, bad := range []string{
		"relative_key", "../escape", "/", "bad\x00key", "$HOME/host_key",
		" " + abs, abs + " ",
	} {
		if _, err := resolveHostKeyPath(dataDir, bad); err == nil {
			t.Fatalf("unsafe host key path %q accepted", bad)
		}
	}
}

func TestLoadOrCreateHostKeyWritesOwnerOnlyAndKeepsParentMode(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(dir, "ssh_host_ed25519")
	pem, err := loadOrCreateHostKey(keyPath)
	if err != nil {
		t.Fatalf("loadOrCreateHostKey: %v", err)
	}
	if len(pem) == 0 {
		t.Fatal("empty host key PEM")
	}
	info, err := os.Stat(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("host key mode = %o, want 600", info.Mode().Perm())
	}
	parentInfo, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if parentInfo.Mode().Perm() != 0o755 {
		t.Fatalf("parent directory mode changed to %o", parentInfo.Mode().Perm())
	}
	if _, err := os.Stat(keyPath + ".pub"); err != nil {
		t.Fatalf("public key missing: %v", err)
	}
	reloaded, err := loadOrCreateHostKey(keyPath)
	if err != nil {
		t.Fatalf("reload existing key: %v", err)
	}
	if string(reloaded) != string(pem) {
		t.Fatal("reloaded host key differs from the first key")
	}
}

func TestLoadOrCreateHostKeyRejectsUnsafeKeyFiles(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	permissive := filepath.Join(dir, "permissive")
	if err := os.WriteFile(permissive, []byte("key"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadOrCreateHostKey(permissive); err == nil {
		t.Fatal("permissive host key accepted")
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(permissive, link); err != nil {
		t.Fatal(err)
	}
	if _, err := loadOrCreateHostKey(link); err == nil {
		t.Fatal("symlink host key accepted")
	}
	parentLink := filepath.Join(t.TempDir(), "linked-data")
	if err := os.Symlink(dir, parentLink); err != nil {
		t.Fatal(err)
	}
	if _, err := loadOrCreateHostKey(filepath.Join(parentLink, "new_key")); err == nil {
		t.Fatal("symlinked host key directory accepted")
	}
	writable := filepath.Join(t.TempDir(), "writable")
	if err := os.Mkdir(writable, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(writable, 0o777); err != nil {
		t.Fatal(err)
	}
	if _, err := loadOrCreateHostKey(filepath.Join(writable, "new_key")); err == nil {
		t.Fatal("group or world writable host key directory accepted")
	}
}

func TestPlanServicesRequiresForeground(t *testing.T) {
	tests := []struct {
		name       string
		mcpEnabled bool
		sshEnabled bool
		wantErr    bool
		wantMCP    bool
		wantSSH    bool
	}{
		{"both enabled", true, true, false, true, true},
		{"mcp only", true, false, false, true, false},
		{"ssh only", false, true, false, false, true},
		{"none enabled", false, false, true, false, false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			mcp, ssh, err := planServices(&config.Config{
				MCP: config.MCPConfig{Enabled: test.mcpEnabled},
				TUI: config.TUIConfig{Enabled: test.sshEnabled, SSHEnabled: test.sshEnabled},
			})
			if (err != nil) != test.wantErr {
				t.Fatalf("planServices error = %v, wantErr %v", err, test.wantErr)
			}
			if mcp != test.wantMCP || ssh != test.wantSSH {
				t.Fatalf("planServices = %v %v, want %v %v", mcp, ssh, test.wantMCP, test.wantSSH)
			}
		})
	}
}
