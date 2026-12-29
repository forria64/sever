package tui

import (
	"strings"
	"testing"
)

func TestSafeURLValidation(t *testing.T) {
	valid := []string{
		"https://example.com/path?q=1",
		"http://example.com",
	}
	for _, raw := range valid {
		if _, ok := safeURL(raw); !ok {
			t.Fatalf("safeURL(%q) rejected", raw)
		}
	}
	invalid := []string{
		"",
		"javascript:alert(1)",
		"file:///etc/passwd",
		"ftp://example.com/file",
		"https://",
		"https://example.com/bad space",
		"https://example.com/\x1b[31m",
		"https://example.com/" + strings.Repeat("a", maxLinkBytes),
	}
	for _, raw := range invalid {
		if _, ok := safeURL(raw); ok {
			t.Fatalf("safeURL(%q) accepted", raw)
		}
	}
}

func TestHitTestLinkAndStableIDs(t *testing.T) {
	regions := []hitRegion{{X: 5, Y: 3, W: 10, Action: hitLink, URL: "https://example.com"}}
	if got, ok := hitTest(regions, 5, 3); !ok || got.URL != "https://example.com" || got.Action != hitLink {
		t.Fatalf("inside hit = %+v ok=%v", got, ok)
	}
	if got, ok := hitTest(regions, 15, 3); ok {
		t.Fatalf("outside hit = %+v", got)
	}
	first := linkID("row", "col", "https://example.com")
	second := linkID("row", "col", "https://example.com")
	other := linkID("row", "col", "https://example.org")
	if first != second || first == other {
		t.Fatalf("link IDs unstable: %q %q %q", first, second, other)
	}
}
