package signatures

import (
	"fmt"
	"net/netip"
	"regexp"
	"regexp/syntax"
	"sort"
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
		case ConfidenceFixed, ConfidenceLikely, ConfidenceSpeculative, ConfidencePublic:
		default:
			return nil, fmt.Errorf(
				"secrets %s: confidence must be fixed, likely, speculative, or public, got %q",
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

	for _, entry := range b.apiSpecPaths.values() {
		compiled, err := compileAPISpecPath(entry)
		if err != nil {
			return nil, err
		}
		sets.APISpecPaths = append(sets.APISpecPaths, compiled)
	}

	seenEnumPaths := map[string]string{}
	for _, entry := range b.enumPaths.values() {
		compiled, err := compileEnumPath(entry)
		if err != nil {
			return nil, err
		}
		if owner, duplicate := seenEnumPaths[compiled.Path]; duplicate {
			return nil, fmt.Errorf(
				"enum_path %s: path %q is already claimed by enum_path %s",
				compiled.Name, compiled.Path, owner)
		}
		seenEnumPaths[compiled.Path] = compiled.Name
		sets.EnumPaths = append(sets.EnumPaths, compiled)
	}

	for _, entry := range b.hostTags.values() {
		compiled, err := compileHostTag(entry)
		if err != nil {
			return nil, err
		}
		sets.HostTags = append(sets.HostTags, compiled)
	}

	for _, entry := range b.endpointPatterns.values() {
		compiled, err := compilePatternEntry(entry, "endpoint_pattern")
		if err != nil {
			return nil, err
		}
		sets.EndpointPatterns = append(sets.EndpointPatterns, EndpointPattern{
			Name: entry.name, Gate: entry.gate, Pattern: compiled,
		})
	}

	for _, entry := range b.denialShapes.values() {
		compiled, err := compileDenialShape(entry)
		if err != nil {
			return nil, err
		}
		sets.DenialShapes = append(sets.DenialShapes, compiled)
	}

	for _, entry := range b.authHeaderHints.values() {
		compiled, err := compilePatternEntry(entry, "auth_header_hint")
		if err != nil {
			return nil, err
		}
		sets.AuthHeaderHints = append(sets.AuthHeaderHints, AuthHeaderHint{
			Name: entry.name, Gate: entry.gate, Pattern: compiled,
		})
	}

	routeParsers, err := compileRouteParsers(b.routeParsers.values())
	if err != nil {
		return nil, err
	}
	sets.RouteParsers = routeParsers

	for _, entry := range b.bundlers.values() {
		compiled, err := compileBundler(entry)
		if err != nil {
			return nil, err
		}
		sets.Bundlers = append(sets.Bundlers, compiled)
	}

	sets.DedupParams = map[string]bool{}
	for _, entry := range b.dedupParams.values() {
		name := strings.ToLower(strings.TrimSpace(entry.name))
		if name == "" {
			return nil, fmt.Errorf("dedup_param: name must not be empty")
		}
		sets.DedupParams[name] = true
	}

	for _, entry := range b.cookieFingerprints.values() {
		compiled, err := compileCookieFingerprint(entry)
		if err != nil {
			return nil, err
		}
		sets.CookieFingerprints = append(sets.CookieFingerprints, compiled)
	}

	for _, entry := range b.headerFingerprints.values() {
		compiled, err := compileHeaderFingerprint(entry)
		if err != nil {
			return nil, err
		}
		sets.HeaderFingerprints = append(sets.HeaderFingerprints, compiled)
	}

	for _, entry := range b.mailFingerprints.values() {
		compiled, err := compileMailFingerprint(entry)
		if err != nil {
			return nil, err
		}
		sets.MailFingerprints = append(sets.MailFingerprints, compiled)
	}

	for _, entry := range b.sinkPatterns.values() {
		compiled, err := compileSinkPattern(entry)
		if err != nil {
			return nil, err
		}
		sets.SinkPatterns = append(sets.SinkPatterns, compiled)
	}

	for _, entry := range b.cats.values() {
		sets.Cats = append(sets.Cats, Cat{Name: entry.name, Pattern: entry.re})
	}

	return sets, nil
}

// compileSinkPattern validates one sink_pattern entry: a non-empty
// name, a known kind, and receiver exclusivity - property kinds carry
// property (plus an optional receiver object), global kinds carry
// global. first_arg is optional and only valid on call kinds. There
// are no regexes in this table: the AST walker matches node kinds,
// and the receiver identity is the pattern.
func compileSinkPattern(entry rawSinkPatternEntry) (SinkPattern, error) {
	compiled := SinkPattern{
		Name:           strings.TrimSpace(entry.name),
		Kind:           SinkKind(strings.TrimSpace(entry.kind)),
		Property:       strings.TrimSpace(entry.property),
		Global:         strings.TrimSpace(entry.global),
		ReceiverObject: strings.TrimSpace(entry.receiverObject),
		FirstArg:       strings.TrimSpace(entry.firstArg),
	}
	if compiled.Name == "" {
		return compiled, fmt.Errorf("sink_pattern: name must not be empty")
	}
	switch compiled.Kind {
	case SinkPropertyAssignment, SinkMethodCall:
		if compiled.Property == "" {
			return compiled, fmt.Errorf("sink_pattern %s: kind %s requires property", compiled.Name, compiled.Kind)
		}
		if compiled.Global != "" {
			return compiled, fmt.Errorf("sink_pattern %s: kind %s must not carry global", compiled.Name, compiled.Kind)
		}
	case SinkGlobalCall, SinkConstructor:
		if compiled.Global == "" {
			return compiled, fmt.Errorf("sink_pattern %s: kind %s requires global", compiled.Name, compiled.Kind)
		}
		if compiled.Property != "" {
			return compiled, fmt.Errorf("sink_pattern %s: kind %s must not carry property", compiled.Name, compiled.Kind)
		}
		if compiled.ReceiverObject != "" {
			return compiled, fmt.Errorf("sink_pattern %s: kind %s must not carry receiver_object", compiled.Name, compiled.Kind)
		}
	default:
		return compiled, fmt.Errorf(
			"sink_pattern %s: kind must be property-assignment, method-call, global-call, or constructor, got %q",
			compiled.Name, entry.kind)
	}
	if compiled.FirstArg != "" {
		if compiled.FirstArg != SinkFirstArgString {
			return compiled, fmt.Errorf(
				"sink_pattern %s: first_arg must be %s, got %q",
				compiled.Name, SinkFirstArgString, entry.firstArg)
		}
		if compiled.Kind != SinkGlobalCall && compiled.Kind != SinkMethodCall {
			return compiled, fmt.Errorf(
				"sink_pattern %s: kind %s must not carry first_arg",
				compiled.Name, compiled.Kind)
		}
	}
	return compiled, nil
}

// nameToProduct derives a product token from a table entry name: the
// same lowercase-kebab normalization the tech entries use.
func nameToProduct(name string) string {
	return strings.ToLower(strings.ReplaceAll(strings.TrimSpace(name), " ", "-"))
}

// compileCookieFingerprint validates one cookie_fingerprint entry: a
// non-empty RE2 name pattern matched case-insensitively against parsed
// cookie names. Distinctive names only - the loader rejects bare
// session-word patterns (session, id, lang) that fire on any stack.
func compileCookieFingerprint(entry rawCookieFingerprint) (CookieFingerprint, error) {
	compiled := CookieFingerprint{
		Name:    strings.TrimSpace(entry.Name),
		Product: strings.TrimSpace(entry.Product),
	}
	if compiled.Name == "" {
		return compiled, fmt.Errorf("cookie_fingerprint: name must not be empty")
	}
	if compiled.Product == "" {
		compiled.Product = nameToProduct(compiled.Name)
	}
	switch strings.ToLower(strings.TrimSpace(entry.Pattern)) {
	case "session", "id", "lang":
		return compiled, fmt.Errorf(
			"cookie_fingerprint %s: bare session-word pattern %q is too generic", compiled.Name, entry.Pattern)
	}
	re, err := regexp.Compile("(?i)" + entry.Pattern)
	if err != nil {
		return compiled, fmt.Errorf("cookie_fingerprint %s: compiling %q: %w", compiled.Name, entry.Pattern, err)
	}
	compiled.Pattern = re
	return compiled, nil
}

// compileHeaderFingerprint validates one header_fingerprint entry: a
// unique key name, the response header to read (defaulting to name),
// and an optional value pattern; a group one in the pattern carries
// the version. Header matching is exact by canonical name, so the
// pattern only ever sees that header's value.
func compileHeaderFingerprint(entry rawHeaderFingerprint) (HeaderFingerprint, error) {
	compiled := HeaderFingerprint{
		Name:    strings.TrimSpace(entry.Name),
		Header:  strings.TrimSpace(entry.Header),
		Product: strings.TrimSpace(entry.Product),
	}
	if compiled.Name == "" {
		return compiled, fmt.Errorf("header_fingerprint: name must not be empty")
	}
	if compiled.Header == "" {
		compiled.Header = compiled.Name
	}
	if compiled.Product == "" {
		compiled.Product = nameToProduct(compiled.Name)
	}
	if strings.TrimSpace(entry.Pattern) == "" {
		return compiled, nil
	}
	re, err := regexp.Compile(entry.Pattern)
	if err != nil {
		return compiled, fmt.Errorf("header_fingerprint %s: compiling %q: %w", compiled.Name, entry.Pattern, err)
	}
	if re.NumSubexp() > 0 {
		if err := guardGroupOne(compiled.Name, "header_fingerprint", entry.Pattern); err != nil {
			return compiled, err
		}
	}
	compiled.Pattern = re
	return compiled, nil
}

// compileMailFingerprint validates one mail_fingerprint entry: a
// non-empty RE2 pattern matched case-insensitively against MX exchange
// hosts. Suffix-shaped patterns; the bare-host rule keeps generic
// words out.
func compileMailFingerprint(entry rawMailFingerprintEntry) (MailFingerprint, error) {
	compiled := MailFingerprint{Name: strings.TrimSpace(entry.name)}
	if compiled.Name == "" {
		return compiled, fmt.Errorf("mail_fingerprint: name must not be empty")
	}
	re, err := regexp.Compile("(?i)" + entry.pattern)
	if err != nil {
		return compiled, fmt.Errorf("mail_fingerprint %s: compiling %q: %w", compiled.Name, entry.pattern, err)
	}
	compiled.Pattern = re
	return compiled, nil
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

func compileAPISpecPath(entry APISpecPath) (APISpecPath, error) {
	compiled := APISpecPath{
		Name: strings.TrimSpace(entry.Name),
		Path: strings.TrimSpace(entry.Path),
		Kind: strings.TrimSpace(entry.Kind),
	}
	if compiled.Name == "" {
		return compiled, fmt.Errorf("api_spec_path: name must not be empty")
	}
	if compiled.Kind == "" {
		return compiled, fmt.Errorf("api_spec_path %s: kind must not be empty", compiled.Name)
	}
	if !strings.HasPrefix(compiled.Path, "/") || strings.Contains(compiled.Path, "://") ||
		strings.ContainsAny(compiled.Path, " \t\n\r") || strings.Contains(compiled.Path, "..") {
		return compiled, fmt.Errorf("api_spec_path %s: path %q must be a rooted path", compiled.Name, entry.Path)
	}
	return compiled, nil
}

func compileEnumPath(entry EnumPath) (EnumPath, error) {
	compiled := EnumPath{
		Name: strings.TrimSpace(entry.Name),
		Path: strings.TrimSpace(entry.Path),
	}
	if compiled.Name == "" {
		return compiled, fmt.Errorf("enum_path: name must not be empty")
	}
	if !strings.HasPrefix(compiled.Path, "/") || compiled.Path == "/" ||
		strings.Contains(compiled.Path, "://") || strings.Contains(compiled.Path, "..") ||
		strings.ContainsAny(compiled.Path, "?# ") ||
		strings.ContainsFunc(compiled.Path, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		return compiled, fmt.Errorf(
			"enum_path %s: path %q must start with /, must not be /, and must not "+
				"contain '://', '..', '?', '#', whitespace, or control bytes",
			compiled.Name, entry.Path)
	}
	return compiled, nil
}

func compileHostTag(entry HostTag) (HostTag, error) {
	compiled := HostTag{Name: strings.ToLower(strings.TrimSpace(entry.Name))}
	if compiled.Name == "" {
		return compiled, fmt.Errorf("host_tag: name must not be empty")
	}
	normalize := func(values []string, field string) ([]string, error) {
		out := make([]string, 0, len(values))
		for _, value := range values {
			value = strings.ToLower(strings.TrimSpace(value))
			if value == "" {
				return nil, fmt.Errorf("host_tag %s: %s entries must not be empty", compiled.Name, field)
			}
			out = append(out, value)
		}
		return out, nil
	}
	var err error
	if compiled.HostTokens, err = normalize(entry.HostTokens, "host_tokens"); err != nil {
		return compiled, err
	}
	if compiled.PathTokens, err = normalize(entry.PathTokens, "path_tokens"); err != nil {
		return compiled, err
	}
	if compiled.CNAMESuffixes, err = normalize(entry.CNAMESuffixes, "cname_suffixes"); err != nil {
		return compiled, err
	}
	compiled.Ports = append(compiled.Ports, entry.Ports...)
	for _, port := range compiled.Ports {
		if port <= 0 || port > 65535 {
			return compiled, fmt.Errorf("host_tag %s: invalid port %d", compiled.Name, port)
		}
	}
	if len(compiled.HostTokens) == 0 && len(compiled.PathTokens) == 0 &&
		len(compiled.CNAMESuffixes) == 0 && len(compiled.Ports) == 0 {
		return compiled, fmt.Errorf("host_tag %s: needs at least one match signal", compiled.Name)
	}
	return compiled, nil
}

// compileRouteParsers validates the route_parser table: names,
// RE2-compilable patterns exposing capture group one, optional gate
// regexes, a known param style, and a sane priority. Output is sorted
// by (priority, name) so the first-wins cascade is deterministic
// regardless of file load order.
func compileRouteParsers(entries []rawRouteParserEntry) ([]RouteParser, error) {
	compiled := make([]RouteParser, 0, len(entries))
	for _, entry := range entries {
		if strings.TrimSpace(entry.name) == "" {
			return nil, fmt.Errorf("route_parser: name must not be empty")
		}
		re, err := regexp.Compile(entry.pattern)
		if err != nil {
			return nil, fmt.Errorf("route_parser %s: compiling %q: %w", entry.name, entry.pattern, err)
		}
		if re.NumSubexp() < 1 {
			return nil, fmt.Errorf("route_parser %s: pattern must expose capture group one", entry.name)
		}
		var gate *regexp.Regexp
		if strings.TrimSpace(entry.gate) != "" {
			gate, err = regexp.Compile(entry.gate)
			if err != nil {
				return nil, fmt.Errorf("route_parser %s: compiling gate %q: %w", entry.name, entry.gate, err)
			}
		}
		style := ParamStyle(strings.TrimSpace(entry.paramStyle))
		switch style {
		case ParamStyleColon, ParamStyleDollar, ParamStyleBracket,
			ParamStyleNone, ParamStyleName:
		default:
			return nil, fmt.Errorf(
				"route_parser %s: param_style must be colon, dollar, bracket, none, or name, got %q",
				entry.name, entry.paramStyle)
		}
		if entry.priority < 0 {
			return nil, fmt.Errorf("route_parser %s: priority must not be negative", entry.name)
		}
		compiled = append(compiled, RouteParser{
			Name: entry.name, Pattern: re, Gate: gate,
			Style: style, Priority: entry.priority,
		})
	}
	sort.SliceStable(compiled, func(i, j int) bool {
		if compiled[i].Priority != compiled[j].Priority {
			return compiled[i].Priority < compiled[j].Priority
		}
		return compiled[i].Name < compiled[j].Name
	})
	return compiled, nil
}

// compileBundler validates one bundler entry: a non-empty name and an
// RE2-compilable fingerprint pattern. No structural check beyond the
// compile: bundler fingerprints are registration identifiers whose
// shapes vary by builder, so a group-one convention would be noise.
func compileBundler(entry rawBundlerEntry) (Bundler, error) {
	compiled := Bundler{Name: strings.TrimSpace(entry.name)}
	if compiled.Name == "" {
		return compiled, fmt.Errorf("bundler: name must not be empty")
	}
	re, err := regexp.Compile(entry.pattern)
	if err != nil {
		return compiled, fmt.Errorf("bundler %s: compiling %q: %w", compiled.Name, entry.pattern, err)
	}
	compiled.Pattern = re
	return compiled, nil
}

func compilePatternEntry(entry rawPatternEntry, set string) (*regexp.Regexp, error) {
	if strings.TrimSpace(entry.name) == "" {
		return nil, fmt.Errorf("%s: name must not be empty", set)
	}
	if strings.TrimSpace(entry.pattern) == "" {
		return nil, fmt.Errorf("%s %s: pattern must not be empty", set, entry.name)
	}
	re, err := regexp.Compile(entry.pattern)
	if err != nil {
		return nil, fmt.Errorf("%s %s: compiling %q: %w", set, entry.name, entry.pattern, err)
	}
	if re.NumSubexp() < 1 {
		return nil, fmt.Errorf("%s %s: pattern must expose capture group one", set, entry.name)
	}
	return re, nil
}

func compileDenialShape(entry rawDenialEntry) (DenialShape, error) {
	compiled := DenialShape{Name: strings.TrimSpace(entry.name)}
	if compiled.Name == "" {
		return compiled, fmt.Errorf("denial_shape: name must not be empty")
	}
	for _, code := range entry.statusCodes {
		if code < minHTTPStatusCode || code > maxHTTPStatusCode {
			return compiled, fmt.Errorf("denial_shape %s: invalid status code %d", compiled.Name, code)
		}
		compiled.StatusCodes = append(compiled.StatusCodes, code)
	}
	for _, name := range entry.headerNames {
		name = strings.ToLower(strings.TrimSpace(name))
		if name == "" {
			return compiled, fmt.Errorf("denial_shape %s: header names must not be empty", compiled.Name)
		}
		compiled.HeaderNames = append(compiled.HeaderNames, name)
	}
	for _, value := range entry.headerValues {
		value = strings.ToLower(strings.TrimSpace(value))
		if value == "" {
			return compiled, fmt.Errorf("denial_shape %s: header values must not be empty", compiled.Name)
		}
		compiled.HeaderValues = append(compiled.HeaderValues, value)
	}
	for _, pattern := range entry.bodyRegexes {
		re, err := regexp.Compile(pattern)
		if err != nil {
			return compiled, fmt.Errorf("denial_shape %s: compiling body %q: %w", compiled.Name, pattern, err)
		}
		compiled.BodyRegexes = append(compiled.BodyRegexes, re)
	}
	for _, pattern := range entry.errorRegexes {
		re, err := regexp.Compile(pattern)
		if err != nil {
			return compiled, fmt.Errorf("denial_shape %s: compiling error %q: %w", compiled.Name, pattern, err)
		}
		compiled.ErrorRegexes = append(compiled.ErrorRegexes, re)
	}
	if len(compiled.HeaderNames) == 0 && len(compiled.HeaderValues) == 0 &&
		len(compiled.BodyRegexes) == 0 && len(compiled.ErrorRegexes) == 0 {
		return compiled, fmt.Errorf("denial_shape %s: needs at least one fingerprint signal", compiled.Name)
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
