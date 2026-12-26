package surface

import (
	"strings"
	"unicode/utf8"

	"github.com/forria64/sever/internal/signatures"
)

// SecretHit is one secret shape match with the truncated preview.
type SecretHit struct {
	Label      string
	Preview    string
	Confidence string
}

// previewChars is the truncation length (hardcoded law).
const previewChars = 12

// maxResourceValue bounds one resource lead's value: a body of only
// resource characters would otherwise stream its whole length into
// the custom-field table.

// maxResourceValue bounds one resource lead's value: a body of only
// resource characters would otherwise stream its whole length into
// the custom-field table.
const maxResourceValue = 256

// ResourceHit is a resource-shaped lead reported with the full value
// (bucket, queue, database names) - split from truncated secrets.
type ResourceHit struct {
	Label string
	Value string
}

// resourcePatterns report full values, not truncated previews.
var resourcePatterns = []ResourcePattern{
	{Name: "s3_bucket", Prefix: "s3://"},
	{Name: "queue_url", Prefix: "sqs://"},
	{Name: "database_name", Prefix: "postgres://"},
	{Name: "database_name", Prefix: "mysql://"},
	{Name: "database_name", Prefix: "mongodb+srv://"},
}

// ResourcePattern is one resource-shaped lead.
type ResourcePattern struct {
	Name   string
	Prefix string
}

// FindSecrets runs the compiled secret shapes over a bundle body.
// Previews are always truncated to previewChars.
func FindSecrets(body []byte, sets *signatures.Sets, maxPerSource int) []SecretHit {
	text := string(body)
	hits := make([]SecretHit, 0, maxPerSource)
	for _, pattern := range sets.Secrets {
		if len(hits) >= maxPerSource {
			break
		}
		matches := pattern.Pattern.FindAllStringSubmatch(text, maxPerSource)
		for _, match := range matches {
			if len(hits) >= maxPerSource {
				break
			}
			value := match[0]
			if len(match) > 1 && match[1] != "" {
				value = match[1]
			}
			hits = append(hits, SecretHit{
				Label:      pattern.Name,
				Preview:    Truncate(value, previewChars),
				Confidence: pattern.Confidence,
			})
		}
	}
	return hits
}

// FindCustomFields runs the compiled custom field patterns over body
// text; capture group one is the value.
func FindCustomFields(body []byte, sets *signatures.Sets, maxFields, maxMatches int) []CustomFieldHit {
	text := string(body)
	var hits []CustomFieldHit
	for _, field := range sets.CustomFields {
		if len(hits) >= maxFields {
			break
		}
		for _, match := range field.Pattern.FindAllStringSubmatch(text, maxMatches) {
			if len(hits) >= maxFields {
				break
			}
			if len(match) < 2 || match[1] == "" {
				continue
			}
			hits = append(hits, CustomFieldHit{Name: field.Name, Value: match[1], Product: field.Product})
		}
	}
	return hits
}

// CustomFieldHit is one extracted custom field value. Product carries
// the entry's inline product for version decomposition; it is empty
// for informational fields.
type CustomFieldHit struct {
	Name    string
	Value   string
	Product string
}

// FindResources reports resource-shaped leads with full values.
func FindResources(body []byte) []ResourceHit {
	text := string(body)
	var hits []ResourceHit
	for _, pattern := range resourcePatterns {
		rest := text
		for {
			idx := strings.Index(rest, pattern.Prefix)
			if idx < 0 {
				break
			}
			rest = rest[idx+len(pattern.Prefix):]
			end := len(rest)
			for i, r := range rest {
				if i >= maxResourceValue || !isResourceChar(r) {
					end = i
					break
				}
			}
			value := rest[:end]
			if value != "" {
				hits = append(hits, ResourceHit{Label: pattern.Name, Value: value})
			}
		}
	}
	return hits
}

func isResourceChar(r rune) bool {
	return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' ||
		r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.'
}

// Truncate cuts s to n bytes on a rune boundary: a cut through a
// multi-byte UTF-8 rune would carry an invalid byte through SQLite
// text columns and JSON output.
func Truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}
