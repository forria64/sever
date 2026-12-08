// Ranges turn an advisory record's own version data into a verdict for
// one product. The keyword search backends return advisories by phrase
// match alone, so without this gate every advisory mentioning the
// product phrase reports regardless of version. Records carry that
// data in two shapes: NVD's CPE configuration nodes (the
// analyst-curated enrichment) and the CNA "affected" array (the
// assigning source's own statement). The CPE tier wins when it names
// the product; the CNA tier is the fallback when no configuration
// names it; a record with neither reports fail-soft.
package cve

import "strings"

// nvdConfigurations mirrors the CPE match structure NVD attaches to a
// CVE record. nil means the record carried no configuration data.
type nvdConfigurations []struct {
	Nodes []cpeNode `json:"nodes"`
}

// cpeNode is one configuration node: its operator decides how the
// member cpeMatch entries combine, and negate inverts the whole node.
type cpeNode struct {
	Operator string     `json:"operator"`
	Negate   bool       `json:"negate"`
	CpeMatch []cpeMatch `json:"cpeMatch"`
}

// cpeMatch is one CPE criterion: the criteria string names the product
// (and may embed an exact version), the bound fields scope the range.
type cpeMatch struct {
	Vulnerable            bool   `json:"vulnerable"`
	Criteria              string `json:"criteria"`
	VersionStartIncluding string `json:"versionStartIncluding"`
	VersionStartExcluding string `json:"versionStartExcluding"`
	VersionEndIncluding   string `json:"versionEndIncluding"`
	VersionEndExcluding   string `json:"versionEndExcluding"`
}

// productIdentity is the match key for one side of a product
// comparison. Tokens shaped like a CPE string (the InternetDB
// inventory) resolve to their own vendor and product segments and
// match CPE criteria exactly; plain tokens match on the normalized
// product segment plus the synonym table.
type productIdentity struct {
	vendor  string
	product string
	isCPE   bool
}

// cpeSynonyms maps a normalized product token to the normalized CPE
// product segments NVD uses for the same software when the spellings
// diverge. Loaded from the product_synonym signature table at startup;
// nil means no equivalence data, which only narrows recall, never
// correctness.
type cpeSynonyms = map[string][]string

// identityOf resolves a stored product token to its match identity.
// CPE-shaped tokens (InternetDB CPEs) parse into segments so the
// verdict compares the exact vendor/product pair; everything else
// normalizes separators away and relies on the synonym table.
func identityOf(token string) productIdentity {
	if vendor, product, ok := cpeSegments(token); ok {
		return productIdentity{
			vendor:  normalizeToken(vendor),
			product: normalizeToken(product),
			isCPE:   true,
		}
	}
	return productIdentity{product: normalizeToken(token)}
}

// cpeSegments extracts vendor and product from either CPE URI form
// (cpe:2.3:a:vendor:product:... or cpe:/a:vendor:product...). The
// component layout after the part segment is identical in both.
// Backslash-escaped colons inside components are not handled: NVD
// criteria and the InternetDB inventory do not use them.
func cpeSegments(criteria string) (vendor, product string, ok bool) {
	rest := criteria
	switch {
	case strings.HasPrefix(rest, "cpe:2.3:"):
		rest = strings.TrimPrefix(rest, "cpe:2.3:")
	case strings.HasPrefix(rest, "cpe:/"):
		rest = strings.TrimPrefix(rest, "cpe:/")
	default:
		return "", "", false
	}
	segments := strings.SplitN(rest, ":", 4)
	if len(segments) < 4 {
		return "", "", false
	}
	return segments[1], segments[2], true
}

// cpeVersion extracts the exact version embedded in a legacy CPE
// criteria string; "*" or a missing segment means none.
func cpeVersion(criteria string) string {
	rest := criteria
	switch {
	case strings.HasPrefix(rest, "cpe:2.3:"):
		rest = strings.TrimPrefix(rest, "cpe:2.3:")
	case strings.HasPrefix(rest, "cpe:/"):
		rest = strings.TrimPrefix(rest, "cpe:/")
	default:
		return ""
	}
	segments := strings.SplitN(rest, ":", 5)
	if len(segments) < 5 || segments[3] == "*" {
		return ""
	}
	return segments[3]
}

// normalizeToken strips everything but lowercase alphanumerics so
// "contact-form-7", "contact_form_7", and "Contact Form 7" compare
// equal to the CPE product segment "contact_form_7".
func normalizeToken(token string) string {
	var builder strings.Builder
	for _, r := range strings.ToLower(token) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			builder.WriteRune(r)
		}
	}
	return builder.String()
}

// matchNamesProduct reports whether one cpeMatch criterion names the
// product identity. Unparseable criteria never name anything.
func matchNamesProduct(match cpeMatch, identity productIdentity, synonyms cpeSynonyms) bool {
	vendor, product, ok := cpeSegments(match.Criteria)
	if !ok {
		return false
	}
	criteriaVendor := normalizeToken(vendor)
	criteriaProduct := normalizeToken(product)
	if identity.isCPE {
		return criteriaProduct == identity.product && criteriaVendor == identity.vendor
	}
	if criteriaProduct == identity.product {
		return true
	}
	for _, synonym := range synonyms[identity.product] {
		if criteriaProduct == synonym {
			return true
		}
	}
	return false
}

// matchCoversVersion reports whether the pinned version falls inside
// one cpeMatch. A legacy criteria string with an embedded version acts
// as an exact-version bound. Unparseable or missing bounds count as
// unbounded (all versions), the fail-soft direction: an advisory that
// names the product with no scoping evidence stays reportable.
func matchCoversVersion(match cpeMatch, version string) bool {
	if embedded := cpeVersion(match.Criteria); embedded != "" {
		return compareVersions(version, embedded) == 0
	}
	if start := match.VersionStartIncluding; start != "" && compareVersions(version, start) < 0 {
		return false
	}
	if start := match.VersionStartExcluding; start != "" && compareVersions(version, start) <= 0 {
		return false
	}
	if end := match.VersionEndIncluding; end != "" && compareVersions(version, end) > 0 {
		return false
	}
	if end := match.VersionEndExcluding; end != "" && compareVersions(version, end) >= 0 {
		return false
	}
	return true
}

// matchHasBounds reports whether the criterion scopes versions at all;
// an unbounded positive criterion is the record's statement that every
// version of the product is affected.
func matchHasBounds(match cpeMatch) bool {
	if match.VersionStartIncluding != "" || match.VersionStartExcluding != "" ||
		match.VersionEndIncluding != "" || match.VersionEndExcluding != "" {
		return true
	}
	return cpeVersion(match.Criteria) != ""
}

// nodeAffectsVersion applies one configuration node's operator over its
// member matches. Positive matches must cover the version, negated
// matches must not match it, and node-level negate inverts the result.
// Matches for other products are ignored: AND chains that combine the
// vulnerable product with operating-system criteria still decide on
// the product's own matches. An AND node with no match for the product
// decides nothing: the node never spoke about this product.
func nodeAffectsVersion(node cpeNode, identity productIdentity, version string, synonyms cpeSynonyms) bool {
	positive := false
	negatedHit := false
	andCovered := true
	matched := false
	for _, match := range node.CpeMatch {
		if !matchNamesProduct(match, identity, synonyms) {
			continue
		}
		matched = true
		satisfied := matchCoversVersion(match, version)
		if match.Vulnerable {
			positive = positive || satisfied
			if !satisfied {
				andCovered = false
			}
		} else if satisfied {
			negatedHit = true
		}
	}
	var affects bool
	switch {
	case strings.EqualFold(node.Operator, "AND"):
		affects = matched && andCovered && !negatedHit
	default:
		affects = positive && !negatedHit
	}
	if node.Negate {
		affects = !affects
	}
	return affects
}

// affectsPinnedVersion decides one advisory for a pinned product. A
// record without configuration data reports (fail-soft, the pre-range
// behavior); a record whose configuration names no matching product
// never reported anything real and drops.
func affectsPinnedVersion(config nvdConfigurations, token string, version string, synonyms cpeSynonyms) bool {
	identity := identityOf(token)
	if len(config) == 0 {
		return true
	}
	for _, entry := range config {
		for _, node := range entry.Nodes {
			if nodeAffectsVersion(node, identity, version, synonyms) {
				return true
			}
		}
	}
	return false
}

// configAffectsAllVersions reports whether the configuration names the
// product with a positive, unbounded criterion: the all-version case
// unpinned products may report.
func configAffectsAllVersions(config nvdConfigurations, token string, synonyms cpeSynonyms) bool {
	identity := identityOf(token)
	for _, entry := range config {
		for _, node := range entry.Nodes {
			if node.Negate {
				continue
			}
			for _, match := range node.CpeMatch {
				if match.Vulnerable && !matchHasBounds(match) && matchNamesProduct(match, identity, synonyms) {
					return true
				}
			}
		}
	}
	return false
}

// cnaAffected mirrors one entry of the CNA "affected" array: the
// assigning source's own statement of which versions are vulnerable.
type cnaAffected struct {
	Vendor   string       `json:"vendor"`
	Product  string       `json:"product"`
	Versions []cnaVersion `json:"versions"`
}

// cnaVersion is one CNA version range entry. An entry with no bound
// fields states that every version in the entry is affected.
type cnaVersion struct {
	Status             string `json:"status"`
	LessThan           string `json:"lessThan"`
	LessThanOrEqual    string `json:"lessThanOrEqual"`
	GreaterThan        string `json:"greaterThan"`
	GreaterThanOrEqual string `json:"greaterThanOrEqual"`
}

// cnaEntryNamesProduct reports whether one affected entry names the
// product identity. CNA product names are verbose display names ("Embed
// Any Document - Embed PDF, Word, PowerPoint and Excel Files"), so the
// comparison is containment of the normalized token in the normalized
// name; the synonym table participates on the plain-token side. A
// containment match is broader than the CPE tier's segment equality
// and can accept family spellings the exact match would drop. Tokens
// below minCNATokenLength only match as a whole word: a short token
// like "go" is a substring of "django", "gogs", and half the catalog.
const minCNATokenLength = 4

func cnaEntryNamesProduct(entry cnaAffected, identity productIdentity, synonyms cpeSynonyms) bool {
	name := normalizeToken(entry.Product)
	if tokenMatchesName(name, identity.product) {
		return true
	}
	for _, synonym := range synonyms[identity.product] {
		if tokenMatchesName(name, synonym) {
			return true
		}
	}
	return false
}

// tokenMatchesName reports whether the normalized token matches the
// normalized CNA name: substring containment for tokens long enough
// not to collide, whole-word otherwise.
func tokenMatchesName(name, token string) bool {
	if token == "" {
		return false
	}
	if len(token) < minCNATokenLength {
		return containsWholeWord(name, token)
	}
	return strings.Contains(name, token)
}

// containsWholeWord reports whether name carries token delimited by
// the start, the end, or a non-alphanumeric character.
func containsWholeWord(name, token string) bool {
	for offset := 0; ; offset++ {
		idx := strings.Index(name[offset:], token)
		if idx < 0 {
			return false
		}
		start := offset + idx
		end := start + len(token)
		if start > 0 && isAlphanumeric(name[start-1]) {
			continue
		}
		if end < len(name) && isAlphanumeric(name[end]) {
			continue
		}
		return true
	}
}

func isAlphanumeric(r byte) bool {
	return r >= 'a' && r <= 'z' || r >= '0' && r <= '9'
}

// cnaVersionAffected reports whether the entry is a vulnerable range;
// "unaffected" and "unknown" entries are the record listing known-good
// or undecidable ranges and never count as evidence of impact. An
// absent status counts as affected: assigning sources omit it.
func cnaVersionAffected(entry cnaVersion) bool {
	switch strings.ToLower(entry.Status) {
	case "", "affected":
		return true
	default:
		return false
	}
}

// cnaVersionHasBounds reports whether the entry scopes a range at all.
func cnaVersionHasBounds(entry cnaVersion) bool {
	return entry.LessThan != "" || entry.LessThanOrEqual != "" ||
		entry.GreaterThan != "" || entry.GreaterThanOrEqual != ""
}

// cnaVersionCovers reports whether the pinned version falls inside one
// CNA version entry. Missing bounds count as unbounded, the same
// fail-soft direction as the CPE tier.
func cnaVersionCovers(entry cnaVersion, version string) bool {
	if start := entry.GreaterThanOrEqual; start != "" && compareVersions(version, start) < 0 {
		return false
	}
	if start := entry.GreaterThan; start != "" && compareVersions(version, start) <= 0 {
		return false
	}
	if end := entry.LessThanOrEqual; end != "" && compareVersions(version, end) > 0 {
		return false
	}
	if end := entry.LessThan; end != "" && compareVersions(version, end) >= 0 {
		return false
	}
	return true
}

// cnaAffectsVersion decides one advisory for a pinned product from the
// CNA affected array: the advisory reports when an affected-status
// entry naming the product covers the version or carries no bounds.
// An entry that names the product but bounds versions elsewhere is the
// record saying those versions are not affected, so it drops.
func cnaAffectsVersion(entries []cnaAffected, token, version string, synonyms cpeSynonyms) bool {
	identity := identityOf(token)
	for _, entry := range entries {
		if !cnaEntryNamesProduct(entry, identity, synonyms) {
			continue
		}
		if len(entry.Versions) == 0 {
			return true
		}
		for _, versionEntry := range entry.Versions {
			if cnaVersionAffected(versionEntry) && cnaVersionCovers(versionEntry, version) {
				return true
			}
		}
	}
	return false
}

// cnaAffectsAllVersions reports whether the CNA array names the product
// with an unbounded affected entry: the all-version case unpinned
// products may report. Bounded entries alone cannot, the same rule the
// CPE tier applies.
func cnaAffectsAllVersions(entries []cnaAffected, token string, synonyms cpeSynonyms) bool {
	identity := identityOf(token)
	for _, entry := range entries {
		if !cnaEntryNamesProduct(entry, identity, synonyms) {
			continue
		}
		if len(entry.Versions) == 0 {
			return true
		}
		for _, versionEntry := range entry.Versions {
			if cnaVersionAffected(versionEntry) && !cnaVersionHasBounds(versionEntry) {
				return true
			}
		}
	}
	return false
}

// compareVersions orders two version strings segment by segment:
// numeric prefixes compare numerically, remainder suffixes rank the
// bare number above any suffixed variant (semver pre-releases sort
// below the release) and compare lexicographically among themselves,
// and missing segments pad as zero so 5.3 equals 5.3.0. The comparison
// is total; it approximates semver where pre-release conventions
// matter.
func compareVersions(left, right string) int {
	leftSegments := strings.Split(left, ".")
	rightSegments := strings.Split(right, ".")
	for index := 0; index < len(leftSegments) || index < len(rightSegments); index++ {
		leftValue, leftSuffix := versionSegment(leftSegments, index)
		rightValue, rightSuffix := versionSegment(rightSegments, index)
		if leftValue != rightValue {
			if leftValue < rightValue {
				return -1
			}
			return 1
		}
		if leftSuffix != rightSuffix {
			if leftSuffix == "" {
				// The bare number sits above every suffixed variant:
				// 1.0.0-rc1 < 1.0.0 (semver pre-release ordering).
				return 1
			}
			if rightSuffix == "" {
				return -1
			}
			if leftSuffix < rightSuffix {
				return -1
			}
			return 1
		}
	}
	return 0
}

// versionSegment reads one segment as a numeric prefix plus remainder;
// indexes past the end pad as zero with no suffix.
func versionSegment(segments []string, index int) (int64, string) {
	if index >= len(segments) {
		return 0, ""
	}
	segment := segments[index]
	var number int64
	var cursor int
	for cursor < len(segment) && segment[cursor] >= '0' && segment[cursor] <= '9' {
		number = number*10 + int64(segment[cursor]-'0')
		cursor++
	}
	return number, segment[cursor:]
}
