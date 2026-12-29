package extract

import (
	"regexp"
	"strings"
)

// Client-rendered form reconstruction: forms a browser builds from JS
// never appear in the crawled HTML, so the bundle bodies are mined for
// the registration shapes. The result is a lead, not a verified form:
// field names come from minified code and the submit target is the
// endpoint the form's fetches reference. Rows carry provenance through
// the page_url (the bundle URL) so triage can distinguish them from
// server-rendered forms.
var (
	jsxNamePattern       = regexp.MustCompile(`[Nn]ame\s*:\s*"([a-zA-Z][a-zA-Z0-9_]{1,40})"`)
	registerFieldPattern = regexp.MustCompile(
		`["']([a-zA-Z][a-zA-Z0-9_]{1,40})["']\s*:\s*Schema`)
	formEventPattern = regexp.MustCompile(
		`\b(?:onSubmit|handleSubmit|preventDefault)\b`)
)

// FormLead is one reconstructed client-rendered form.
type FormLead struct {
	// Action is the submit endpoint the bundle references, empty when
	// none was found.
	Action string
	// Method is POST for reconstruction leads; the real verb is
	// unknown until the form is observed live.
	Method string
	Fields []string
}

// ExtractFormLeadsCounted reconstructs form leads and reports how many
// field names were skipped by the field cap. A non-positive maxFields
// disables the extractor: no leads and zero skipped.
func ExtractFormLeadsCounted(body []byte, maxFields int) ([]FormLead, int) {
	if maxFields <= 0 {
		return nil, 0
	}
	text := string(body)
	if !formEventPattern.MatchString(text) {
		return nil, 0
	}
	fields, skipped := collectFieldNames(text, maxFields)
	if len(fields) == 0 {
		return nil, skipped
	}
	lead := FormLead{Method: "POST", Fields: fields}
	lead.Action = firstAPIAction(text)
	return []FormLead{lead}, skipped
}

// ExtractFormLeads reconstructs candidate client-rendered forms from a
// bundle body: a submit handler proves form intent; field names come
// from `name: "..."` object keys and known form-schema registrations.
// maxFields caps the field list.
func ExtractFormLeads(body []byte, maxFields int) []FormLead {
	leads, _ := ExtractFormLeadsCounted(body, maxFields)
	return leads
}

// collectFieldNames gathers form-field-shaped identifiers, deduped,
// capped at maxFields, and returns the skipped unique field count.
func collectFieldNames(text string, maxFields int) ([]string, int) {
	if maxFields <= 0 {
		return nil, 0
	}
	var fields []string
	seen := map[string]bool{}
	skipped := 0
	add := func(name string) bool {
		lower := strings.ToLower(name)
		if seen[lower] || !isFormFieldName(name) {
			return true
		}
		seen[lower] = true
		if len(fields) >= maxFields {
			skipped++
			return skipped < countedSkipWindow
		}
		fields = append(fields, name)
		return true
	}
	forEachMatch(jsxNamePattern, text, func(loc []int) bool {
		if len(loc) < 4 || loc[2] < 0 || loc[3] < 0 {
			return true
		}
		return add(text[loc[2]:loc[3]])
	})
	if skipped < countedSkipWindow {
		forEachMatch(registerFieldPattern, text, func(loc []int) bool {
			if len(loc) < 4 || loc[2] < 0 || loc[3] < 0 {
				return true
			}
			return add(text[loc[2]:loc[3]])
		})
	}
	return fields, skipped
}

// isFormFieldName is a length sanity check: 2 to 40 characters. Field
// names alone are not form evidence - common labels appear in ordinary
// code - so ExtractFormLeads accepts a name only alongside a submit
// handler it also found in the bundle.
func isFormFieldName(name string) bool {
	if len(name) < 2 || len(name) > 40 {
		return false
	}
	return true
}

// apiActionPattern is the /api/-shaped submit target for a
// reconstructed form; compiled once, the package convention.
var apiActionPattern = regexp.MustCompile(`["'](/api/[a-zA-Z0-9_\-./]{2,80})["']`)

// firstAPIAction returns the first /api/-shaped path in the bundle,
// the most likely submit target for a reconstructed form.
func firstAPIAction(text string) string {
	match := apiActionPattern.FindStringSubmatch(text)
	if match == nil {
		return ""
	}
	return match[1]
}
