package tui

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"runtime"
	"time"
)

// OpenURLFunc opens one validated URL in the local browser.
type OpenURLFunc func(context.Context, string) error

const openTimeout = 5 * time.Second

// systemOpen launches the local desktop browser for a validated URL.
func systemOpen(ctx context.Context, rawURL string) error {
	safe, ok := safeURL(rawURL)
	if !ok {
		return errors.New("refusing to open an invalid URL")
	}
	openCtx, cancel := context.WithTimeout(ctx, openTimeout)
	defer cancel()
	var name string
	var args []string
	switch runtime.GOOS {
	case "darwin":
		name, args = "open", []string{safe}
	case "windows":
		name, args = "rundll32", []string{"url.dll,FileProtocolHandler", safe}
	default:
		name, args = "xdg-open", []string{safe}
	}
	cmd := exec.CommandContext(openCtx, name, args...) //nolint:gosec // fixed OS opener allowlist; URL validated above.
	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("opening browser: %w", err)
	}
	return nil
}
