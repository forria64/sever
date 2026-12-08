package signatures

import (
	"fmt"
	"net/netip"
	"regexp"
	"regexp/syntax"
	"strings"
)

// The valid HTTP status range for wall_marker status signals.
const (
	minHTTPStatusCode = 100
	maxHTTPStatusCode = 599
)

// compile validates every accumulated entry and produces the read-only
// Sets: enum checks, RE2 compilation, CIDR parsing, and required-field
// rules. Any failure names the offending entry.
func (b *builder) compile() (*Sets, error) {
	sets := &Sets{
		TechLiterals: b.techLiterals.values(),
	}

	// Dynamic CIDR sources in first-definition order, default table
	// before overlays.
	for _, name := range b.cidrOrder {
		sets.CidrSources = append(sets.CidrSources, b.cidrSources[name])
	}

	for _, literal := range sets.TechLiterals {
		if err := validateTechFields(literal.Name, literal.Source, literal.Mode); err != nil {
			return nil, err
		}
		if len(literal.Literals) == 0 {
			return nil, fmt.Errorf("tech_literal %s: literals must not be empty", literal.Name)
		}
		if err := validateProductField(literal.Product, "tech_literal", literal.Name); err != nil {
			return nil, err
		}
		if err := validateAliasRefs(literal.Aliases, "tech_literal", literal.Name); err != nil {
			return nil, err
		}
		if len(literal.Paths) > 0 {
			if literal.Product == "" {
				return nil, fmt.Errorf(
					"tech_literal %s: paths requires product to be set", literal.Name)
			}
			for _, path := range literal.Paths {
				if strings.TrimSpace(path) == "" {
					return nil, fmt.Errorf(
						"tech_literal %s: paths entries must not be empty", literal.Name)
				}
			}
		}
	}

	for _, key := range b.techRegexes.order {
		entry := b.techRegexes.byKey[key]
		if err := validateTechFields(entry.name, entry.source, entry.mode); err != nil {
			return nil, err
		}
		if err := validateProductField(entry.product, "tech_regex", entry.name); err != nil {
			return nil, err
		}
		if err := validateAliasRefs(entry.aliases, "tech_regex", entry.name); err != nil {
			return nil, err
		}
		if len(entry.patterns) == 0 {
			return nil, fmt.Errorf("tech_regex %s: pattern list must not be empty", entry.name)
		}
		// The gate is a plain substring prefilter that runs before the
		// regex as a cheap fast-path.
		compiled := make([]GatedPattern, 0, len(entry.patterns))
		for _, pattern := range entry.patterns {
			re, err := regexp.Compile(pattern.Regex)
			if err != nil {
				return nil, fmt.Errorf("tech_regex %s: compiling %q: %w", entry.name, pattern.Regex, err)
			}
			versionGroup := false
			if re.NumSubexp() > 0 {
				if err := guardGroupOne(entry.name, "tech_regex", pattern.Regex); err != nil {
					return nil, err
				}
				versionGroup = true
			}
			compiled = append(compiled, GatedPattern{
				Raw:          pattern.Regex,
				Pattern:      re,
				Gate:         pattern.Gate,
				VersionGroup: versionGroup,
			})
		}
		sets.TechRegexes = append(sets.TechRegexes, TechRegex{
			Name:     entry.name,
			Source:   entry.source,
			Mode:     entry.mode,
			Patterns: compiled,
			Product:  entry.product,
			Aliases:  entry.aliases,
		})
	}

	for _, entry := range b.secrets.values() {
		re, err := regexp.Compile(entry.pattern)
		if err != nil {
			return nil, fmt.Errorf("secrets %s: compiling %q: %w", entry.name, entry.pattern, err)
		}
		confidence := entry.confidence
		if confidence == "" {
			confidence = ConfidenceSpeculative
		}
		switch confidence {
		case ConfidenceFixed, ConfidenceLikely, ConfidenceSpeculative:
		default:
			return nil, fmt.Errorf(
				"secrets %s: confidence must be fixed, likely, or speculative, got %q",
				entry.name, confidence)
		}
		sets.Secrets = append(sets.Secrets, Secret{Name: entry.name, Pattern: re, Confidence: confidence})
	}

	for _, entry := range b.customFields.values() {
		re, err := regexp.Compile(entry.pattern)
		if err != nil {
			return nil, fmt.Errorf("custom_field %s: compiling %q: %w", entry.name, entry.pattern, err)
		}
		if err := validateProductField(entry.product, "custom_field", entry.name); err != nil {
			return nil, err
		}
		if err := validateAliasRefs(entry.aliases, "custom_field", entry.name); err != nil {
			return nil, err
		}
		sets.CustomFields = append(sets.CustomFields, CustomField{
			Name: entry.name, Pattern: re, Product: entry.product,
			Aliases: entry.aliases,
		})
	}

	for _, entry := range b.assetPatterns.values() {
		if err := validateProductField(entry.product, "asset_pattern", entry.name); err != nil {
			return nil, err
		}
		if err := validateAliasRefs(entry.aliases, "asset_pattern", entry.name); err != nil {
			return nil, err
		}
		re, err := regexp.Compile(entry.pattern)
		if err != nil {
			return nil, fmt.Errorf("asset_pattern %s: compiling %q: %w", entry.name, entry.pattern, err)
		}
		if re.NumSubexp() > 0 {
			if err := guardGroupOne(entry.name, "asset_pattern", entry.pattern); err != nil {
				return nil, err
			}
		}
		sets.AssetPatterns = append(sets.AssetPatterns, AssetPattern{
			Name: entry.name, Product: entry.product, Pattern: re,
			Aliases: entry.aliases,
		})
	}

	for _, entry := range b.attribution.values() {
		compiled, err := compileAttribution(entry)
		if err != nil {
			return nil, err
		}
		sets.Attribution = append(sets.Attribution, compiled)
	}

	nonEndpoint := map[string]bool{}
	for _, entry := range b.nonEndpointHosts.values() {
		if entry.Name == "" {
			return nil, fmt.Errorf("non_endpoint_host: name must not be empty")
		}
		if len(entry.Hosts) == 0 {
			return nil, fmt.Errorf("non_endpoint_host %s: hosts must not be empty", entry.Name)
		}
		for _, host := range entry.Hosts {
			host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
			if host == "" {
				return nil, fmt.Errorf("non_endpoint_host %s: empty host entry", entry.Name)
			}
			nonEndpoint[host] = true
		}
	}
	sets.NonEndpointHosts = nonEndpoint

	productSynonyms := map[string][]string{}
	for _, entry := range b.productSynonyms.values() {
		if err := validateProductSynonym(entry); err != nil {
			return nil, err
		}
		key := normalizeProductToken(entry.Product)
		if _, exists := productSynonyms[key]; exists {
			return nil, fmt.Errorf(
				"product_synonym %s: two entries normalize to the same token %q; the same key in two files of the same tier fails",
				entry.Product, key)
		}
		segments := make([]string, 0, len(entry.CPE))
		for _, segment := range entry.CPE {
			segments = append(segments, normalizeProductToken(segment))
		}
		productSynonyms[key] = segments
	}
	sets.ProductSynonyms = productSynonyms

	for _, entry := range b.wallMarkers.values() {
		compiled, err := compileWallMarker(entry)
		if err != nil {
			return nil, err
		}
		sets.WallMarkers = append(sets.WallMarkers, compiled)
	}

	return sets, nil
}

// compileWallMarker validates one wall_marker entry: a name, at least
// one match signal, sane status codes, and RE2-compilable body
// regexes. Header names and values are lowercased at load so the
// runtime comparison never allocates or fails on case.
func compileWallMarker(entry rawWallMarkerEntry) (WallMarker, error) {
	compiled := WallMarker{Name: entry.name}
	if strings.TrimSpace(entry.name) == "" {
		return compiled, fmt.Errorf("wall_marker: name must not be empty")
	}
	if len(entry.statusCodes) == 0 && len(entry.headerNames) == 0 &&
		len(entry.headerValues) == 0 && len(entry.bodyRegexes) == 0 {
		return compiled, fmt.Errorf(
			"wall_marker %s: needs at least one signal (status_codes, header_names, header_values, or body_regexes)",
			entry.name)
	}
	for _, code := range entry.statusCodes {
		if code < minHTTPStatusCode || code > maxHTTPStatusCode {
			return compiled, fmt.Errorf(
				"wall_marker %s: status code %d is not a valid HTTP status", entry.name, code)
		}
		compiled.StatusCodes = append(compiled.StatusCodes, code)
	}
	for _, name := range entry.headerNames {
		name = strings.ToLower(strings.TrimSpace(name))
		if name == "" {
			return compiled, fmt.Errorf("wall_marker %s: header names must not be empty", entry.name)
		}
		compiled.HeaderNames = append(compiled.HeaderNames, name)
	}
	for _, value := range entry.headerValues {
		value = strings.ToLower(strings.TrimSpace(value))
		if value == "" {
			return compiled, fmt.Errorf("wall_marker %s: header values must not be empty", entry.name)
		}
		compiled.HeaderValues = append(compiled.HeaderValues, value)
	}
	for _, pattern := range entry.bodyRegexes {
		re, err := regexp.Compile(pattern)
		if err != nil {
			return compiled, fmt.Errorf("wall_marker %s: compiling %q: %w", entry.name, pattern, err)
		}
		compiled.BodyRegexes = append(compiled.BodyRegexes, re)
	}
	return compiled, nil
}

// validateProductSynonym enforces the equivalence contract: a non-blank
// product token and at least one non-blank CPE segment spelling.
func validateProductSynonym(entry rawProductSynonym) error {
	if strings.TrimSpace(entry.Product) == "" {
		return fmt.Errorf("product_synonym: product must not be empty")
	}
	if len(entry.CPE) == 0 {
		return fmt.Errorf("product_synonym %s: cpe list must not be empty", entry.Product)
	}
	for _, segment := range entry.CPE {
		if strings.TrimSpace(segment) == "" {
			return fmt.Errorf(
				"product_synonym %s: cpe segments must not be empty", entry.Product)
		}
	}
	return nil
}

// normalizeProductToken strips everything but lowercase alphanumerics,
// the same shape the CVE pass compares with: "Next.js" and "next_js"
// collapse to the same key. The comparison lives in the cve package;
// this mirror keeps the loaded table in the stored shape so the pass
// never normalizes at match time.
func normalizeProductToken(token string) string {
	var builder strings.Builder
	for _, r := range strings.ToLower(token) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			builder.WriteRune(r)
		}
	}
	return builder.String()
}

func compileAttribution(entry rawAttributionEntry) (AttributionEntry, error) {
	compiled := AttributionEntry{
		Name:           entry.name,
		CNAMESuffix:    entry.cnameSuffix,
		Fingerprints:   entry.fingerprints,
		NXDomain:       entry.nxDomain,
		Classification: Classification(entry.classification),
		Viability:      Viability(entry.viability),
	}

	for _, cidr := range entry.ipCIDRs {
		prefix, err := netip.ParsePrefix(cidr)
		if err != nil {
			return compiled, fmt.Errorf("attribution %s: parsing cidr %q: %w", entry.name, cidr, err)
		}
		compiled.IPCIDRs = append(compiled.IPCIDRs, prefix.Masked())
	}

	if compiled.CNAMESuffix == "" && len(compiled.IPCIDRs) == 0 {
		return compiled, fmt.Errorf(
			"attribution %s: needs cname_suffix or ip_cidrs to match anything", compiled.Name)
	}
	switch compiled.Classification {
	case ClassificationPlatform, ClassificationProxy:
	default:
		return compiled, fmt.Errorf(
			"attribution %s: classification must be platform or proxy, got %q",
			compiled.Name, entry.classification)
	}
	if len(compiled.Fingerprints) > 0 {
		switch compiled.Viability {
		case ViabilityViable, ViabilityFuzzy:
		default:
			return compiled, fmt.Errorf(
				"attribution %s: viability must be viable or fuzzy when fingerprints exist, got %q",
				compiled.Name, entry.viability)
		}
	}
	// An nxdomain entry signals through DNS absence, so it may carry no
	// fingerprints at all - but it then needs a viability grade for the
	// takeover candidate it produces.
	if compiled.NXDomain && len(compiled.Fingerprints) == 0 {
		switch compiled.Viability {
		case ViabilityViable, ViabilityFuzzy:
		default:
			return compiled, fmt.Errorf(
				"attribution %s: nxdomain entries without fingerprints still need viability, got %q",
				compiled.Name, entry.viability)
		}
	}
	return compiled, nil
}

// validateProductField enforces the inline product law: when an entry
// declares product, the value is used as-is, so it must be a real
// non-blank token.
func validateProductField(product, set, name string) error {
	if product != "" && strings.TrimSpace(product) == "" {
		return fmt.Errorf("%s %s: product must not be empty when set", set, name)
	}
	return nil
}

// validateAliasRefs enforces the folded spelling contract: every pair
// carries both halves after trimming, and one entry never answers to
// the same spelling twice.
func validateAliasRefs(refs []AliasRef, set, name string) error {
	seen := map[string]bool{}
	for _, ref := range refs {
		from := strings.TrimSpace(ref.From)
		if from == "" {
			return fmt.Errorf("%s %s: aliases from must not be empty", set, name)
		}
		if strings.TrimSpace(ref.To) == "" {
			return fmt.Errorf("%s %s: alias from %q needs a non-empty to", set, name, ref.From)
		}
		if seen[from] {
			return fmt.Errorf("%s %s: duplicate alias from %q", set, name, from)
		}
		seen[from] = true
	}
	return nil
}

// guardGroupOne enforces the group-1 convention: when a pattern
// captures a group one, every string that group can capture must be
// version-shaped (digits, dots, an optional leading v, padding
// spaces). A capture that can yield arbitrary text (a `(.*)`-style
// group) would feed garbage to version decomposition, so it fails
// startup and names the entry.
func guardGroupOne(name, context, raw string) error {
	tree, err := syntax.Parse(raw, syntax.Perl)
	if err != nil {
		// regexp.Compile already accepted the pattern; a parse
		// disagreement here is a guard bug, not an entry bug.
		return fmt.Errorf("%s %s: parsing %q for the group-1 guard: %w", context, name, raw, err)
	}
	group := firstCaptureGroup(tree)
	if group == nil {
		return nil
	}
	if !capturesVersionShaped(group) {
		return fmt.Errorf("%s %s: group 1 is not version-shaped in %s", context, name, raw)
	}
	return nil
}

// firstCaptureGroup returns the first OpCapture in source order, or
// nil when the pattern captures nothing.
func firstCaptureGroup(re *syntax.Regexp) *syntax.Regexp {
	if re.Op == syntax.OpCapture {
		return re
	}
	for _, sub := range re.Sub {
		if found := firstCaptureGroup(sub); found != nil {
			return found
		}
	}
	return nil
}

// versionRuneSegments is the closed set of runes a version-shaped
// capture may contain: digits, dots, the version prefix v or V, and
// the padding spaces patterns like `[ 0-9.]+` allow.
var versionRuneSegments = [][2]rune{
	{'0', '9'},
	{'.', '.'},
	{' ', ' '},
	{'v', 'v'},
	{'V', 'V'},
}

// capturesVersionShaped reports whether every string the subtree can
// match consists only of version runes. Negated classes and any-char
// nodes fail: their language includes letters.
func capturesVersionShaped(re *syntax.Regexp) bool {
	switch re.Op {
	case syntax.OpLiteral:
		for _, r := range re.Rune {
			if !runeIsVersionShaped(r) {
				return false
			}
		}
		return true
	case syntax.OpCharClass:
		for i := 0; i < len(re.Rune); i += 2 {
			lo, hi := re.Rune[i], re.Rune[i+1]
			if !rangeIsVersionShaped(lo, hi) {
				return false
			}
		}
		return true
	case syntax.OpAnyChar, syntax.OpAnyCharNotNL:
		return false
	case syntax.OpConcat, syntax.OpAlternate, syntax.OpStar, syntax.OpPlus,
		syntax.OpQuest, syntax.OpRepeat, syntax.OpCapture:
		for _, sub := range re.Sub {
			if !capturesVersionShaped(sub) {
				return false
			}
		}
		return true
	case syntax.OpEmptyMatch, syntax.OpNoMatch, syntax.OpBeginLine,
		syntax.OpEndLine, syntax.OpBeginText, syntax.OpEndText,
		syntax.OpWordBoundary, syntax.OpNoWordBoundary:
		return true
	default:
		return false
	}
}

func runeIsVersionShaped(r rune) bool {
	for _, segment := range versionRuneSegments {
		if r >= segment[0] && r <= segment[1] {
			return true
		}
	}
	return false
}

// rangeIsVersionShaped reports whether [lo, hi] sits entirely inside
// one allowed segment; a range that spans segments covers runes
// between them, which the allowed set does not contain.
func rangeIsVersionShaped(lo, hi rune) bool {
	for _, segment := range versionRuneSegments {
		if lo >= segment[0] && hi <= segment[1] {
			return true
		}
	}
	return false
}

func validateTechFields(name string, source Source, mode Mode) error {
	switch source {
	case SourceBody, SourceHeader:
	default:
		return fmt.Errorf("tech signature %s: source must be body or header, got %q", name, source)
	}
	switch mode {
	case ModeAny, ModeAll:
	default:
		return fmt.Errorf("tech signature %s: mode must be any or all, got %q", name, mode)
	}
	if name == "" {
		return fmt.Errorf("tech signature name must not be empty")
	}
	if strings.Contains(name, "\"") {
		return fmt.Errorf("tech signature name %q must not contain quotes", name)
	}
	return nil
}
