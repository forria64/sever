package tui

import (
	"fmt"
	"hash/fnv"
	"net/url"
	"strings"
)

const maxLinkBytes = 2000

type hitAction int

const (
	hitLink hitAction = iota + 1
)

// hitRegion is one clickable cell span recorded while rendering a frame.
type hitRegion struct {
	X, Y, W int
	Action  hitAction
	URL     string
}

// safeURL validates a target-derived URL for OSC 8 and browser opening.
func safeURL(raw string) (string, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" || len(raw) > maxLinkBytes {
		return "", false
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] <= 0x20 || raw[i] >= 0x7f {
			return "", false
		}
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return "", false
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", false
	}
	if parsed.Host == "" {
		return "", false
	}
	normalized := parsed.String()
	if len(normalized) > maxLinkBytes {
		return "", false
	}
	for i := 0; i < len(normalized); i++ {
		if normalized[i] <= 0x20 || normalized[i] >= 0x7f {
			return "", false
		}
	}
	return normalized, true
}

func hitTest(regions []hitRegion, x, y int) (hitRegion, bool) {
	for _, region := range regions {
		if y == region.Y && x >= region.X && x < region.X+region.W {
			return region, true
		}
	}
	return hitRegion{}, false
}

// linkID builds a stable hyperlink id from link identity parts.
func linkID(parts ...string) string {
	hash := fnv.New64a()
	for _, part := range parts {
		_, _ = hash.Write([]byte(part))
		_, _ = hash.Write([]byte{0})
	}
	return fmt.Sprintf("sever-%x", hash.Sum64())
}
