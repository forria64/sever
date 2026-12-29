package tui

import (
	"strings"
	"testing"
	"time"
)

func TestFormatTimestampStringNormalizesUTCAndFractional(t *testing.T) {
	inputs := []string{
		"2026-12-27T00:25:10Z",
		"2026-12-27T00:25:10.3242Z",
	}
	for _, input := range inputs {
		parsed, err := time.Parse(time.RFC3339Nano, input)
		if err != nil {
			t.Fatalf("parse fixture %q: %v", input, err)
		}
		want := parsed.Local().Format(displayTimeLayout)
		got := formatTimestampString(input)
		if got != want {
			t.Fatalf("formatTimestampString(%q) = %q, want %q", input, got, want)
		}
		if strings.ContainsAny(got, "TZ") || strings.Contains(got, ".") {
			t.Fatalf("display timestamp still has wire format characters: %q", got)
		}
	}
}

func TestFormatTimestampStringFallbacks(t *testing.T) {
	if got := formatTimestampString("  "); got != "--" {
		t.Fatalf("empty timestamp = %q, want --", got)
	}
	if got := formatTimestampString("\x1b[31m2026-12-27T00:25:10Z"); got != formatTimestampString("2026-12-27T00:25:10Z") {
		t.Fatalf("sanitized timestamp mismatch: %q", got)
	}
	if got := formatTimestampString("t1"); got != "t1" {
		t.Fatalf("unparseable fallback = %q, want t1", got)
	}
	if got := formatDisplayTime(time.Time{}); got != "--" {
		t.Fatalf("zero time = %q, want --", got)
	}
}

func TestParseTimestampInputAcceptsLocalAndRFC3339(t *testing.T) {
	localInput := "2026-12-27 00:25:10"
	parsed, err := parseTimestampInput(localInput)
	if err != nil {
		t.Fatalf("parse local: %v", err)
	}
	if got := parsed.Format(displayTimeLayout); got != localInput {
		t.Fatalf("local round trip = %q, want %q", got, localInput)
	}
	for _, input := range []string{"2026-12-27T00:25:10Z", "2026-12-27T00:25:10.3242Z", "2026-12-27T02:25:10+02:00"} {
		if _, err := parseTimestampInput(input); err != nil {
			t.Fatalf("parse RFC3339 %q: %v", input, err)
		}
	}
	if _, err := parseTimestampInput("not-a-time"); err == nil {
		t.Fatal("invalid timestamp accepted")
	}
	if parsed, err := parseTimestampInput("  "); err != nil || !parsed.IsZero() {
		t.Fatalf("empty timestamp = %v %v", parsed, err)
	}
}

func TestNormalizeTimestampValueLeavesNonTimestampsAlone(t *testing.T) {
	url := "https://example.com/2026-12-27T00:25:10Z"
	if got := normalizeTimestampValue(url); got != url {
		t.Fatalf("URL was normalized: %q", got)
	}
	input := "2026-12-27T00:25:10.3242Z"
	if got := normalizeTimestampValue(input); strings.Contains(got, "Z") || strings.Contains(got, ".") {
		t.Fatalf("timestamp not normalized: %q", got)
	}
}
