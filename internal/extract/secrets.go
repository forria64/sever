package extract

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

// FindSecretsCounted runs the compiled secret shapes and reports how many
// unique matches were skipped by the cap. A non-positive cap disables
// the extractor: no hits and zero skipped.
func FindSecretsCounted(body []byte, sets *signatures.Sets, maxPerSource int) ([]SecretHit, int) {
	if sets == nil || len(sets.Secrets) == 0 || maxPerSource <= 0 {
		return nil, 0
	}
	text := string(body)
	hits := make([]SecretHit, 0, maxPerSource)
	seen := map[string]bool{}
	skipped := 0
	for _, pattern := range sets.Secrets {
		if pattern.Pattern == nil || skipped >= countedSkipWindow {
			break
		}
		forEachMatch(pattern.Pattern, text, func(loc []int) bool {
			if len(loc) < 2 {
				return true
			}
			value := text[loc[0]:loc[1]]
			if len(loc) >= 4 && loc[2] >= 0 && loc[3] >= 0 && loc[2] != loc[3] {
				value = text[loc[2]:loc[3]]
			}
			key := pattern.Name + "\x00" + value
			if seen[key] {
				return true
			}
			seen[key] = true
			if len(hits) >= maxPerSource {
				skipped++
				return skipped < countedSkipWindow
			}
			hits = append(hits, SecretHit{
				Label:      pattern.Name,
				Preview:    Truncate(value, previewChars),
				Confidence: pattern.Confidence,
			})
			return true
		})
	}
	return hits, skipped
}

// FindSecrets runs the compiled secret shapes over a bundle body.
// Previews are always truncated to previewChars.
func FindSecrets(body []byte, sets *signatures.Sets, maxPerSource int) []SecretHit {
	hits, _ := FindSecretsCounted(body, sets, maxPerSource)
	return hits
}

// FindCustomFieldsCounted runs the compiled custom field patterns over
// body text, where capture group one is the value, and reports how many
// values were skipped by maxFields or the per-pattern maxMatches cap. A
// non-positive cap disables the extractor: no hits and zero skipped.
func FindCustomFieldsCounted(body []byte, sets *signatures.Sets, maxFields, maxMatches int) ([]CustomFieldHit, int) {
	if sets == nil || maxFields <= 0 || maxMatches <= 0 {
		return nil, 0
	}
	text := string(body)
	var hits []CustomFieldHit
	skipped := 0
	for _, field := range sets.CustomFields {
		if field.Pattern == nil || skipped >= countedSkipWindow {
			break
		}
		rawMatches := 0
		forEachMatch(field.Pattern, text, func(loc []int) bool {
			rawMatches++
			valid := len(loc) >= 4 && loc[2] >= 0 && loc[3] >= 0 && loc[2] != loc[3]
			if !valid {
				return true
			}
			if rawMatches > maxMatches || len(hits) >= maxFields {
				skipped++
				return skipped < countedSkipWindow
			}
			hits = append(hits, CustomFieldHit{
				Name: field.Name, Value: text[loc[2]:loc[3]], Product: field.Product,
			})
			return true
		})
	}
	return hits, skipped
}

// FindCustomFields runs the compiled custom field patterns over body
// text; capture group one is the value.
func FindCustomFields(body []byte, sets *signatures.Sets, maxFields, maxMatches int) []CustomFieldHit {
	hits, _ := FindCustomFieldsCounted(body, sets, maxFields, maxMatches)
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

// FindResourcesCounted reports resource-shaped leads with full values
// and how many unique leads were skipped by the cap. A non-positive max
// disables the extractor: no hits and zero skipped.
func FindResourcesCounted(body []byte, max int) ([]ResourceHit, int) {
	if max <= 0 {
		return nil, 0
	}
	text := string(body)
	var hits []ResourceHit
	seen := map[string]bool{}
	skipped := 0
	for _, pattern := range resourcePatterns {
		if skipped >= countedSkipWindow {
			break
		}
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
			if value == "" {
				continue
			}
			key := pattern.Name + "\x00" + value
			if seen[key] {
				continue
			}
			seen[key] = true
			if len(hits) >= max {
				skipped++
				if skipped >= countedSkipWindow {
					break
				}
				continue
			}
			hits = append(hits, ResourceHit{Label: pattern.Name, Value: value})
		}
	}
	return hits, skipped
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
