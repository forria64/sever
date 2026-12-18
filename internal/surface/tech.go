package surface

import (
	"net/http"
	"strings"

	"github.com/forria/sever/internal/signatures"
)

// TechHit is one detected technology: the label the pages table
// stores, plus the version evidence the entry captured decomposed to
// a product/version pair (empty when the label is versionless or the
// pair is unusable).
type TechHit struct {
	Label   string
	Product string
	Version string
}

// detectTech runs the literal table then the gated regex table over
// body and header text. All-mode entries need every literal; regex
// entries only try patterns whose gate literal is present. Labels cap
// at maxLabels per page. Version emission is independent of match
// counting: a ModeAll entry whose pattern captures a version on one
// branch still satisfies its mode by the bare match.
//
// headerLines is the "name: value" rendering of the response headers;
// SourceHeader entries match against it.
func detectTech(
	body []byte, headerLines []string, cookieNames []string,
	headers http.Header, sets *signatures.Sets, maxLabels int,
) []TechHit {
	bodyText := strings.ToLower(string(body))
	headerText := strings.ToLower(strings.Join(headerLines, "\n"))

	var hits []TechHit
	seen := map[string]bool{}
	add := func(hit TechHit) {
		if seen[hit.Label] || len(hits) >= maxLabels {
			return
		}
		seen[hit.Label] = true
		hits = append(hits, hit)
	}

	for _, literal := range sets.TechLiterals {
		haystack := bodyText
		if literal.Source == signatures.SourceHeader {
			haystack = headerText
		}
		matched := 0
		for _, candidate := range literal.Literals {
			if strings.Contains(haystack, strings.ToLower(candidate)) {
				matched++
				if literal.Mode == signatures.ModeAny {
					break
				}
			}
		}
		if literal.Mode == signatures.ModeAll {
			if matched == len(literal.Literals) && len(literal.Literals) > 0 {
				add(TechHit{Label: literal.Name})
			}
		} else if matched > 0 {
			add(TechHit{Label: literal.Name})
		}
	}

	for _, regexEntry := range sets.TechRegexes {
		haystack := bodyText
		if regexEntry.Source == signatures.SourceHeader {
			haystack = headerText
		}
		matched := 0
		captured := ""
		for _, pattern := range regexEntry.Patterns {
			if pattern.Gate != "" && !strings.Contains(haystack, strings.ToLower(pattern.Gate)) {
				continue
			}
			match := pattern.Pattern.FindStringSubmatch(haystack)
			if match == nil {
				continue
			}
			matched++
			if pattern.VersionGroup && len(match) > 1 && match[1] != "" && captured == "" {
				captured = match[1]
			}
			if regexEntry.Mode == signatures.ModeAny {
				break
			}
		}
		if regexEntry.Mode == signatures.ModeAll {
			if matched == len(regexEntry.Patterns) && len(regexEntry.Patterns) > 0 {
				add(techHit(regexEntry, captured))
			}
		} else if matched > 0 {
			add(techHit(regexEntry, captured))
		}
	}

	for _, fingerprint := range sets.CookieFingerprints {
		matched := false
		for _, cookie := range cookieNames {
			if fingerprint.Pattern.MatchString(cookie) {
				matched = true
				break
			}
		}
		if matched {
			add(TechHit{Label: fingerprint.Product, Product: fingerprint.Product})
		}
	}

	for _, fingerprint := range sets.HeaderFingerprints {
		values := headers.Values(fingerprint.Name)
		if len(values) == 0 {
			continue
		}
		if fingerprint.Pattern == nil {
			add(TechHit{Label: fingerprint.Product, Product: fingerprint.Product})
			continue
		}
		for _, value := range values {
			match := fingerprint.Pattern.FindStringSubmatch(value)
			if match == nil {
				continue
			}
			hit := TechHit{Label: fingerprint.Product, Product: fingerprint.Product}
			if len(match) > 1 && match[1] != "" {
				if record, ok := DecomposeTechLabel(fingerprint.Product, fingerprint.Product, match[1]); ok {
					hit.Version = record.Version
				}
			}
			add(hit)
			break
		}
	}
	return hits
}

// techHit decomposes one label's captured version into the product
// pair; versionless entries keep an empty product and version.
func techHit(entry signatures.TechRegex, captured string) TechHit {
	hit := TechHit{Label: entry.Name}
	if captured == "" {
		return hit
	}
	if record, ok := DecomposeTechLabel(entry.Name, entry.Product, captured); ok {
		hit.Product = record.Product
		hit.Version = record.Version
	}
	return hit
}

// techLabels strips hits to the label list the pages table stores.
func techLabels(hits []TechHit) []string {
	labels := make([]string, len(hits))
	for i, hit := range hits {
		labels[i] = hit.Label
	}
	return labels
}
