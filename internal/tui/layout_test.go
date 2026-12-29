package tui

import "testing"

func TestComputeLayout(t *testing.T) {
	if layout := computeLayout(89, 20, false); !layout.TooSmall {
		t.Fatal("narrow terminal must be too small")
	}
	layout := computeLayout(90, 24, true)
	if layout.TooSmall || layout.Header.H != 1 || layout.Divider.Y != 1 || layout.Divider.H != 1 ||
		layout.Detail.Y != 2 || layout.Detail.H != 1 || layout.DetailDivider.Y != 3 ||
		layout.Tabs.Y != 4 || layout.Tabs.H != 1 || layout.TabDivider.Y != 5 ||
		layout.FooterDivider.Y != 20 || layout.Footer.Y != 21 ||
		layout.AlertDivider.Y != 22 || layout.Alert.Y != 23 || layout.Body.Y != 6 {
		t.Fatalf("tabbed layout wrong: %+v", layout)
	}
	if layout.Body.H != 14 {
		t.Fatalf("tabbed body height = %d, want 14", layout.Body.H)
	}
	if layout.Alert.H != 1 || layout.FooterDivider.H != 1 || layout.AlertDivider.H != 1 {
		t.Fatalf("divider layout wrong: %+v %+v %+v", layout.FooterDivider, layout.AlertDivider, layout.Alert)
	}
	plain := computeLayout(90, 24, false)
	if plain.Body.Y != 2 || plain.Body.H != 18 || plain.Alert.Y != 23 ||
		plain.Footer.Y != 21 || plain.FooterDivider.Y != 20 || plain.AlertDivider.Y != 22 {
		t.Fatalf("plain layout wrong: %+v", plain)
	}
}

func TestDisplayWidthHelpers(t *testing.T) {
	if got := padRight("abc", 6); got != "abc   " {
		t.Fatalf("padRight = %q", got)
	}
	if got := truncateDisplay("abcdefghij", 6); got != "abc..." {
		t.Fatalf("truncateDisplay = %q", got)
	}
	if got := truncateDisplay("abc", 6); got != "abc" {
		t.Fatalf("short truncate = %q", got)
	}
	if got := displayWidth("世界"); got != 4 {
		t.Fatalf("wide display width = %d", got)
	}
}
