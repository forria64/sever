package surface

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
)

// ExtractSourceMapURL reads the sourceMappingURL comment (tail only).
var sourceMapURLPattern = regexp.MustCompile(
	`sourceMappingURL=(data:application/json[^,\s]*,([^\s]+)|[^\s]+)`)

// ExtractSourceMapURL returns the inline payload or the external map
// URL reference from the bundle tail.
func ExtractSourceMapURL(tail []byte) (inlinePayload string, mapURL string, ok bool) {
	match := sourceMapURLPattern.FindSubmatch(tail)
	if match == nil {
		return "", "", false
	}
	if match[2] != nil {
		// Inline base64 payload.
		decoded, err := decodeBase64(string(match[2]))
		if err != nil {
			return "", string(match[1]), true
		}
		return decoded, "", true
	}
	return "", strings.TrimSpace(string(match[1])), true
}

// decodeBase64 decodes an inline sourceMappingURL payload, tolerating
// both standard and URL-safe alphabets.
func decodeBase64(payload string) (string, error) {
	payload = strings.TrimSpace(payload)
	if decoded, err := base64.StdEncoding.DecodeString(payload); err == nil {
		return string(decoded), nil
	}
	decoded, err := base64.URLEncoding.DecodeString(payload)
	if err != nil {
		return "", fmt.Errorf("decoding inline source map: %w", err)
	}
	return string(decoded), nil
}

// DecodeSourceMap parses a source map body and returns the source
// count; secrets are mined by the caller over sourcesContent.
func DecodeSourceMap(body []byte) (int, []string, error) {
	var sourceMap struct {
		Sources        []string `json:"sources"`
		SourcesContent []string `json:"sourcesContent"`
	}
	if err := json.Unmarshal(body, &sourceMap); err != nil {
		return 0, nil, fmt.Errorf("parsing source map: %w", err)
	}
	return len(sourceMap.Sources), sourceMap.SourcesContent, nil
}
