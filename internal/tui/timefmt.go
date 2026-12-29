package tui

import (
	"fmt"
	"strings"
	"time"
)

const displayTimeLayout = "2006-01-02 15:04:05"

// formatDisplayTime renders one timestamp in the shared local display format.
func formatDisplayTime(value time.Time) string {
	if value.IsZero() {
		return "--"
	}
	return value.Local().Format(displayTimeLayout)
}

// parseStoredTimestamp accepts the UTC RFC3339 variants written by the store.
func parseStoredTimestamp(text string) (time.Time, bool) {
	if parsed, err := time.Parse(time.RFC3339Nano, text); err == nil {
		return parsed, true
	}
	if parsed, err := time.Parse(time.RFC3339, text); err == nil {
		return parsed, true
	}
	return time.Time{}, false
}

// formatTimestampString normalizes a stored timestamp for display and
// falls back to the sanitized raw value when parsing fails.
func formatTimestampString(raw string) string {
	cleaned := sanitizeText(strings.TrimSpace(raw))
	if cleaned == "" {
		return "--"
	}
	parsed, ok := parseStoredTimestamp(cleaned)
	if !ok {
		return cleaned
	}
	return formatDisplayTime(parsed)
}

// normalizeTimestampValue formats only strings that parse as stored
// timestamps, leaving other row values unchanged.
func normalizeTimestampValue(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return raw
	}
	if _, ok := parseStoredTimestamp(trimmed); !ok {
		return raw
	}
	return formatTimestampString(trimmed)
}

// parseTimestampInput accepts the standard local display format and the
// stored RFC3339 variants for filter panel input.
func parseTimestampInput(raw string) (time.Time, error) {
	text := strings.TrimSpace(raw)
	if text == "" {
		return time.Time{}, nil
	}
	if parsed, err := time.ParseInLocation(displayTimeLayout, text, time.Local); err == nil {
		return parsed, nil
	}
	if parsed, ok := parseStoredTimestamp(text); ok {
		return parsed, nil
	}
	return time.Time{}, fmt.Errorf("invalid timestamp %q", raw)
}
