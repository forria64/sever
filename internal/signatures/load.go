// Package signatures owns the data-driven pattern sets: tech
// literals, gated tech regexes, secret shapes, custom field patterns,
// the attribution table shared by the gate and takeover confirmation,
// and the bot-wall markers the catchall stage consults.
//
// License attribution: the tech signature tables are a derived work
// based on the Wappalyzer technology fingerprints as maintained by
// enthec/webappanalyzer (GPL-3.0), and the bulk secret-shape corpus is
// derived from gitleaks' detection rules (MIT). See NOTICE.
//
// The sets load from the binary-owned base directory plus operator
// overlays directly under the signatures directory. The base is
// rewritten by the sever binary at startup, so the two layers are
// distinguished by position, never by filename. Every regex compiles
// under RE2 at startup, so operator patterns are structurally
// ReDoS-safe.
package signatures

import (
	"embed"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/BurntSushi/toml"
)

//go:embed base/*.toml
var baseFS embed.FS

// BaseFile is one embedded base file exposed for seeding.
type BaseFile struct {
	Name    string
	Content []byte
}

// BaseFiles returns the embedded base files in lexicographic name
// order, ready for the composition root to hand to config.Seed.
func BaseFiles() ([]BaseFile, error) {
	entries, err := baseFS.ReadDir("base")
	if err != nil {
		return nil, fmt.Errorf("reading embedded base: %w", err)
	}
	files := make([]BaseFile, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() || filepath.Ext(entry.Name()) != ".toml" {
			continue
		}
		content, err := baseFS.ReadFile("base/" + entry.Name())
		if err != nil {
			return nil, fmt.Errorf("reading embedded base %s: %w", entry.Name(), err)
		}
		files = append(files, BaseFile{Name: entry.Name(), Content: content})
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Name < files[j].Name })
	return files, nil
}

// currentSchemaVersion is the schema this binary understands. A
// mismatch is a warning, never an overwrite.
const currentSchemaVersion = 1

type rawTechLiteral struct {
	Name     string        `toml:"name"`
	Source   string        `toml:"source"`
	Mode     string        `toml:"mode"`
	Literals []string      `toml:"literals"`
	Product  string        `toml:"product"`
	Paths    []string      `toml:"paths"`
	Aliases  []rawAliasRef `toml:"aliases"`
}

type rawGatedPattern struct {
	Regex string `toml:"regex"`
	Gate  string `toml:"gate"`
}

type rawTechRegex struct {
	Name    string            `toml:"name"`
	Source  string            `toml:"source"`
	Mode    string            `toml:"mode"`
	Product string            `toml:"product"`
	Pattern []rawGatedPattern `toml:"pattern"`
	Aliases []rawAliasRef     `toml:"aliases"`
}

type rawSecret struct {
	Name       string `toml:"name"`
	Pattern    string `toml:"pattern"`
	Confidence string `toml:"confidence"`
}

type rawCustomField struct {
	Name    string        `toml:"name"`
	Pattern string        `toml:"pattern"`
	Product string        `toml:"product"`
	Aliases []rawAliasRef `toml:"aliases"`
}

// rawAssetPattern is one curated asset URL version pattern; capture
// group one is the version.
type rawAssetPattern struct {
	Name    string        `toml:"name"`
	Product string        `toml:"product"`
	Pattern string        `toml:"pattern"`
	Aliases []rawAliasRef `toml:"aliases"`
}

// rawAliasRef is one product spelling an entry answers to, with the
// token the evidence resolves to.
type rawAliasRef struct {
	From string `toml:"from"`
	To   string `toml:"to"`
}

// toAliasRefs converts the decoded raw pairs to the exported type.
func toAliasRefs(raw []rawAliasRef) []AliasRef {
	if len(raw) == 0 {
		return nil
	}
	refs := make([]AliasRef, 0, len(raw))
	for _, ref := range raw {
		refs = append(refs, AliasRef(ref))
	}
	return refs
}

type rawAttribution struct {
	Name           string   `toml:"name"`
	CNAMESuffix    string   `toml:"cname_suffix"`
	IPCIDRs        []string `toml:"ip_cidrs"`
	Fingerprints   []string `toml:"fingerprints"`
	NXDomain       bool     `toml:"nxdomain"`
	Classification string   `toml:"classification"`
	Viability      string   `toml:"viability"`
}

// rawCidrSource is one dynamic provider CIDR feed definition.
type rawCidrSource struct {
	Name           string  `toml:"name"`
	URL            string  `toml:"url"`
	Format         string  `toml:"format"`
	Filter         string  `toml:"filter"`
	Classification string  `toml:"classification"`
	RefreshHours   float64 `toml:"refresh_hours"`
}

type rawNonEndpointHost struct {
	Name  string   `toml:"name"`
	Hosts []string `toml:"hosts"`
}

// rawProductSynonym is one token-to-CPE equivalence for the CVE pass.
type rawProductSynonym struct {
	Product string   `toml:"product"`
	CPE     []string `toml:"cpe"`
}

// rawWallMarker is one bot-wall fingerprint definition.
type rawWallMarker struct {
	Name         string   `toml:"name"`
	StatusCodes  []int    `toml:"status_codes"`
	HeaderNames  []string `toml:"header_names"`
	HeaderValues []string `toml:"header_values"`
	BodyRegexes  []string `toml:"body_regexes"`
}

type rawAPISpecPath struct {
	Name string `toml:"name"`
	Path string `toml:"path"`
	Kind string `toml:"kind"`
}

type rawEnumPath struct {
	Name string `toml:"name"`
	Path string `toml:"path"`
}

type rawHostTag struct {
	Name          string   `toml:"name"`
	HostTokens    []string `toml:"host_tokens"`
	PathTokens    []string `toml:"path_tokens"`
	CNAMESuffixes []string `toml:"cname_suffixes"`
	Ports         []int    `toml:"ports"`
}

type rawEndpointPattern struct {
	Name    string `toml:"name"`
	Pattern string `toml:"pattern"`
	Gate    string `toml:"gate"`
}

type rawDenialShape struct {
	Name         string   `toml:"name"`
	StatusCodes  []int    `toml:"status_codes"`
	HeaderNames  []string `toml:"header_names"`
	HeaderValues []string `toml:"header_values"`
	BodyRegexes  []string `toml:"body_regexes"`
	ErrorRegexes []string `toml:"error_regexes"`
}

type rawAuthHeaderHint struct {
	Name    string `toml:"name"`
	Pattern string `toml:"pattern"`
	Gate    string `toml:"gate"`
}

type rawRouteParser struct {
	Name       string `toml:"name"`
	Pattern    string `toml:"pattern"`
	Gate       string `toml:"gate"`
	ParamStyle string `toml:"param_style"`
	Priority   int    `toml:"priority"`
}

type rawBundler struct {
	Name    string `toml:"name"`
	Pattern string `toml:"pattern"`
}

type rawDedupParam struct {
	Name string `toml:"name"`
}

type rawCookieFingerprint struct {
	Name    string `toml:"name"`
	Pattern string `toml:"pattern"`
	Product string `toml:"product"`
}

type rawHeaderFingerprint struct {
	Name    string `toml:"name"`
	Header  string `toml:"header"`
	Pattern string `toml:"pattern"`
	Product string `toml:"product"`
}

type rawMailFingerprint struct {
	Name    string `toml:"name"`
	Pattern string `toml:"pattern"`
}

type rawSinkPattern struct {
	Name           string `toml:"name"`
	Kind           string `toml:"kind"`
	Property       string `toml:"property"`
	Global         string `toml:"global"`
	ReceiverObject string `toml:"receiver_object"`
	FirstArg       string `toml:"first_arg"`
}

type rawCat struct {
	Name    string `toml:"name"`
	Pattern string `toml:"pattern"`
}

type rawFile struct {
	SchemaVersion      int                    `toml:"schema_version"`
	TechLiterals       []rawTechLiteral       `toml:"tech_literal"`
	TechRegexes        []rawTechRegex         `toml:"tech_regex"`
	Secrets            []rawSecret            `toml:"secret"`
	CustomFields       []rawCustomField       `toml:"custom_field"`
	Attribution        []rawAttribution       `toml:"attribution"`
	AssetPatterns      []rawAssetPattern      `toml:"asset_pattern"`
	CidrSources        []rawCidrSource        `toml:"cidr_source"`
	NonEndpointHosts   []rawNonEndpointHost   `toml:"non_endpoint_host"`
	ProductSynonyms    []rawProductSynonym    `toml:"product_synonym"`
	WallMarkers        []rawWallMarker        `toml:"wall_marker"`
	APISpecPaths       []rawAPISpecPath       `toml:"api_spec_path"`
	EnumPaths          []rawEnumPath          `toml:"enum_path"`
	HostTags           []rawHostTag           `toml:"host_tag"`
	EndpointPatterns   []rawEndpointPattern   `toml:"endpoint_pattern"`
	DenialShapes       []rawDenialShape       `toml:"denial_shape"`
	AuthHeaderHints    []rawAuthHeaderHint    `toml:"auth_header_hint"`
	RouteParsers       []rawRouteParser       `toml:"route_parser"`
	Bundlers           []rawBundler           `toml:"bundler"`
	DedupParams        []rawDedupParam        `toml:"dedup_param"`
	CookieFingerprints []rawCookieFingerprint `toml:"cookie_fingerprint"`
	HeaderFingerprints []rawHeaderFingerprint `toml:"header_fingerprint"`
	MailFingerprints   []rawMailFingerprint   `toml:"mail_fingerprint"`
	SinkPatterns       []rawSinkPattern       `toml:"sink_pattern"`
	Cats               []rawCat               `toml:"cat"`
}

// entryKey identifies a set entry for the merge rules. Tech entries
// carry a source dimension because one technology legitimately holds a
// body row and a header row; attribution carries the CNAME suffix
// because one service may claim several.
type entryKey struct {
	set    string
	name   string
	source string
	suffix string
}

// tier distinguishes the binary-owned base files from operator
// overlays. An overlay may override any base entry by key; base keys
// are owned by exactly one file by construction.
type tier int

const (
	tierBase tier = iota
	tierOverlay
)

// origin records which file last provided an entry and at which tier,
// so the merge rules can reject a base-vs-base or overlay-vs-overlay
// collision while allowing an overlay to override a base entry.
type origin struct {
	file string
	tier tier
}

// mergedSet accumulates one set's entries in first-appearance order,
// with override-by-name replacing the stored value.
type mergedSet[T any] struct {
	order []entryKey
	byKey map[entryKey]T
}

func newMergedSet[T any]() mergedSet[T] {
	return mergedSet[T]{byKey: map[entryKey]T{}}
}

func (m *mergedSet[T]) put(key entryKey, value T) {
	if _, exists := m.byKey[key]; !exists {
		m.order = append(m.order, key)
	}
	m.byKey[key] = value
}

func (m *mergedSet[T]) values() []T {
	result := make([]T, 0, len(m.order))
	for _, key := range m.order {
		result = append(result, m.byKey[key])
	}
	return result
}

// rawTechRegexEntry carries one tech_regex entry between load and
// compile.
type rawTechRegexEntry struct {
	name     string
	source   Source
	mode     Mode
	product  string
	patterns []rawGatedPattern
	aliases  []AliasRef
}

type rawSecretEntry struct {
	name       string
	pattern    string
	confidence string
}

type rawAttributionEntry struct {
	name           string
	cnameSuffix    string
	ipCIDRs        []string
	fingerprints   []string
	nxDomain       bool
	classification string
	viability      string
}

type builder struct {
	techLiterals       mergedSet[TechLiteral]
	techRegexes        mergedSet[rawTechRegexEntry]
	secrets            mergedSet[rawSecretEntry]
	customFields       mergedSet[rawCustomFieldEntry]
	assetPatterns      mergedSet[rawAssetPatternEntry]
	attribution        mergedSet[rawAttributionEntry]
	cidrSources        map[string]CidrSource
	cidrOrigin         map[string]origin
	cidrOrder          []string
	nonEndpointHosts   mergedSet[rawNonEndpointHost]
	productSynonyms    mergedSet[rawProductSynonym]
	wallMarkers        mergedSet[rawWallMarkerEntry]
	apiSpecPaths       mergedSet[APISpecPath]
	enumPaths          mergedSet[EnumPath]
	hostTags           mergedSet[HostTag]
	endpointPatterns   mergedSet[rawPatternEntry]
	denialShapes       mergedSet[rawDenialEntry]
	authHeaderHints    mergedSet[rawPatternEntry]
	routeParsers       mergedSet[rawRouteParserEntry]
	bundlers           mergedSet[rawBundlerEntry]
	dedupParams        mergedSet[rawDedupParamEntry]
	cookieFingerprints mergedSet[rawCookieFingerprint]
	headerFingerprints mergedSet[rawHeaderFingerprint]
	mailFingerprints   mergedSet[rawMailFingerprintEntry]
	sinkPatterns       mergedSet[rawSinkPatternEntry]
	cats               mergedSet[rawCatEntry]
}

type rawRouteParserEntry struct {
	name       string
	pattern    string
	gate       string
	paramStyle string
	priority   int
}

type rawBundlerEntry struct {
	name    string
	pattern string
}

type rawDedupParamEntry struct {
	name string
}

type rawPatternEntry struct {
	name    string
	gate    string
	pattern string
}

type rawDenialEntry struct {
	name         string
	statusCodes  []int
	headerNames  []string
	headerValues []string
	bodyRegexes  []string
	errorRegexes []string
}

type rawMailFingerprintEntry struct {
	name    string
	pattern string
}

type rawSinkPatternEntry struct {
	name           string
	kind           string
	property       string
	global         string
	receiverObject string
	firstArg       string
}

type rawCatEntry struct {
	name string
	re   *regexp.Regexp
}

type rawCustomFieldEntry struct {
	name    string
	pattern string
	product string
	aliases []AliasRef
}

type rawAssetPatternEntry struct {
	name    string
	product string
	pattern string
	aliases []AliasRef
}

type rawWallMarkerEntry struct {
	name         string
	statusCodes  []int
	headerNames  []string
	headerValues []string
	bodyRegexes  []string
}

// Load reads the signatures tree: every base *.toml under baseDir in
// lexicographic order, then every operator overlay *.toml directly
// under overlayDir in lexicographic order. Overlays add entries and may
// override a base entry by key; one key claimed by two overlays fails
// loudly. An overlay named default.toml is rejected: the name is
// reserved for the base seed, and silence would reinterpret the old
// seed layout as additive. Schema-version warnings go to warnWriter.
func Load(baseDir, overlayDir string, warnWriter io.Writer) (*Sets, error) {
	if baseDir == "" {
		return nil, fmt.Errorf("signatures base dir is empty")
	}
	if overlayDir == "" {
		return nil, fmt.Errorf("signatures dir is empty")
	}
	basePaths, err := listTOMLFiles(baseDir, "")
	if err != nil {
		return nil, err
	}
	if len(basePaths) == 0 {
		return nil, fmt.Errorf("no base files under %s", baseDir)
	}
	overlays, err := listTOMLFiles(overlayDir, "default.toml")
	if err != nil {
		return nil, err
	}

	b := newBuilder()
	origins := map[entryKey]origin{}
	for _, path := range basePaths {
		if err := loadFile(path, tierBase, b, origins, warnWriter); err != nil {
			return nil, err
		}
	}
	for _, path := range overlays {
		if err := loadFile(path, tierOverlay, b, origins, warnWriter); err != nil {
			return nil, err
		}
	}
	return b.compile()
}

// listTOMLFiles lists the *.toml files directly under dir in
// lexicographic order, skipping directories. Nested directories are
// never recursed. An overlay named default.toml fails startup: the
// name is reserved for the binary-owned base seed, and silence would
// reinterpret the old seed layout as additive.
func listTOMLFiles(dir, reserved string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", dir, err)
	}
	var files []string
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".toml") {
			continue
		}
		if reserved != "" && entry.Name() == reserved {
			return nil, fmt.Errorf("%s: default.toml is reserved for the base seed; rename the overlay",
				filepath.Join(dir, entry.Name()))
		}
		files = append(files, filepath.Join(dir, entry.Name()))
	}
	sort.Strings(files)
	return files, nil
}

func newBuilder() *builder {
	return &builder{
		techLiterals:       newMergedSet[TechLiteral](),
		techRegexes:        newMergedSet[rawTechRegexEntry](),
		secrets:            newMergedSet[rawSecretEntry](),
		customFields:       newMergedSet[rawCustomFieldEntry](),
		assetPatterns:      newMergedSet[rawAssetPatternEntry](),
		attribution:        newMergedSet[rawAttributionEntry](),
		cidrSources:        map[string]CidrSource{},
		cidrOrigin:         map[string]origin{},
		nonEndpointHosts:   newMergedSet[rawNonEndpointHost](),
		productSynonyms:    newMergedSet[rawProductSynonym](),
		wallMarkers:        newMergedSet[rawWallMarkerEntry](),
		apiSpecPaths:       newMergedSet[APISpecPath](),
		enumPaths:          newMergedSet[EnumPath](),
		hostTags:           newMergedSet[HostTag](),
		endpointPatterns:   newMergedSet[rawPatternEntry](),
		denialShapes:       newMergedSet[rawDenialEntry](),
		authHeaderHints:    newMergedSet[rawPatternEntry](),
		routeParsers:       newMergedSet[rawRouteParserEntry](),
		bundlers:           newMergedSet[rawBundlerEntry](),
		dedupParams:        newMergedSet[rawDedupParamEntry](),
		cookieFingerprints: newMergedSet[rawCookieFingerprint](),
		headerFingerprints: newMergedSet[rawHeaderFingerprint](),
		mailFingerprints:   newMergedSet[rawMailFingerprintEntry](),
		sinkPatterns:       newMergedSet[rawSinkPatternEntry](),
		cats:               newMergedSet[rawCatEntry](),
	}
}

func loadFile(path string, fileTier tier, b *builder, origins map[entryKey]origin, warnWriter io.Writer) error {
	name := filepath.Base(path)
	raw := rawFile{}
	metadata, err := toml.DecodeFile(path, &raw)
	if err != nil {
		return fmt.Errorf("reading %s: %w", path, err)
	}
	if err := strictCheck(metadata, path); err != nil {
		return err
	}
	if raw.SchemaVersion != currentSchemaVersion {
		detail := fmt.Sprintf("declares schema_version %d", raw.SchemaVersion)
		if raw.SchemaVersion == 0 {
			detail = "missing schema_version"
		}
		// A warning that cannot be printed must not block loading.
		_, _ = fmt.Fprintf(warnWriter, "signatures: %s %s, expected %d; loading anyway\n",
			name, detail, currentSchemaVersion)
	}

	claims := map[entryKey]string{}
	claim := func(key entryKey) error {
		return claimEntry(claims, origins, key, name, fileTier)
	}

	for _, entry := range raw.TechLiterals {
		key := entryKey{set: "tech_literal", name: entry.Name, source: entry.Source}
		if err := claim(key); err != nil {
			return err
		}
		b.techLiterals.put(key, TechLiteral{
			Name:     entry.Name,
			Source:   Source(entry.Source),
			Mode:     Mode(entry.Mode),
			Literals: entry.Literals,
			Product:  entry.Product,
			Paths:    entry.Paths,
			Aliases:  toAliasRefs(entry.Aliases),
		})
	}

	for _, entry := range raw.TechRegexes {
		key := entryKey{set: "tech_regex", name: entry.Name, source: entry.Source}
		if err := claim(key); err != nil {
			return err
		}
		b.techRegexes.put(key, rawTechRegexEntry{
			name:     entry.Name,
			source:   Source(entry.Source),
			mode:     Mode(entry.Mode),
			product:  entry.Product,
			patterns: entry.Pattern,
			aliases:  toAliasRefs(entry.Aliases),
		})
	}

	for _, entry := range raw.Secrets {
		key := entryKey{set: "secret", name: entry.Name}
		if err := claim(key); err != nil {
			return err
		}
		b.secrets.put(key, rawSecretEntry{
			name:       entry.Name,
			pattern:    entry.Pattern,
			confidence: entry.Confidence,
		})
	}

	for _, entry := range raw.CustomFields {
		key := entryKey{set: "custom_field", name: entry.Name}
		if err := claim(key); err != nil {
			return err
		}
		b.customFields.put(key, rawCustomFieldEntry{
			name: entry.Name, pattern: entry.Pattern, product: entry.Product,
			aliases: toAliasRefs(entry.Aliases),
		})
	}

	for _, entry := range raw.AssetPatterns {
		key := entryKey{set: "asset_pattern", name: entry.Name}
		if err := claim(key); err != nil {
			return err
		}
		b.assetPatterns.put(key, rawAssetPatternEntry{
			name: entry.Name, product: entry.Product, pattern: entry.Pattern,
			aliases: toAliasRefs(entry.Aliases),
		})
	}

	for _, entry := range raw.Attribution {
		key := entryKey{set: "attribution", name: entry.Name, suffix: entry.CNAMESuffix}
		if err := claim(key); err != nil {
			return err
		}
		b.attribution.put(key, rawAttributionEntry{
			name:           entry.Name,
			cnameSuffix:    strings.ToLower(entry.CNAMESuffix),
			ipCIDRs:        entry.IPCIDRs,
			fingerprints:   entry.Fingerprints,
			nxDomain:       entry.NXDomain,
			classification: entry.Classification,
			viability:      entry.Viability,
		})
	}

	for _, entry := range raw.NonEndpointHosts {
		key := entryKey{set: "non_endpoint_host", name: entry.Name}
		if err := claim(key); err != nil {
			return err
		}
		b.nonEndpointHosts.put(key, entry)
	}

	for _, entry := range raw.ProductSynonyms {
		key := entryKey{set: "product_synonym", name: entry.Product}
		if err := claim(key); err != nil {
			return err
		}
		b.productSynonyms.put(key, entry)
	}

	for _, entry := range raw.WallMarkers {
		key := entryKey{set: "wall_marker", name: entry.Name}
		if err := claim(key); err != nil {
			return err
		}
		b.wallMarkers.put(key, rawWallMarkerEntry{
			name:         entry.Name,
			statusCodes:  entry.StatusCodes,
			headerNames:  entry.HeaderNames,
			headerValues: entry.HeaderValues,
			bodyRegexes:  entry.BodyRegexes,
		})
	}

	for _, entry := range raw.APISpecPaths {
		key := entryKey{set: "api_spec_path", name: entry.Name}
		if err := claim(key); err != nil {
			return err
		}
		b.apiSpecPaths.put(key, APISpecPath(entry))
	}

	for _, entry := range raw.EnumPaths {
		key := entryKey{set: "enum_path", name: entry.Name}
		if err := claim(key); err != nil {
			return err
		}
		b.enumPaths.put(key, EnumPath(entry))
	}

	for _, entry := range raw.HostTags {
		key := entryKey{set: "host_tag", name: entry.Name}
		if err := claim(key); err != nil {
			return err
		}
		b.hostTags.put(key, HostTag(entry))
	}

	for _, entry := range raw.EndpointPatterns {
		key := entryKey{set: "endpoint_pattern", name: entry.Name}
		if err := claim(key); err != nil {
			return err
		}
		b.endpointPatterns.put(key, rawPatternEntry{
			name: entry.Name, gate: entry.Gate, pattern: entry.Pattern,
		})
	}

	for _, entry := range raw.DenialShapes {
		key := entryKey{set: "denial_shape", name: entry.Name}
		if err := claim(key); err != nil {
			return err
		}
		b.denialShapes.put(key, rawDenialEntry{
			name:         entry.Name,
			statusCodes:  entry.StatusCodes,
			headerNames:  entry.HeaderNames,
			headerValues: entry.HeaderValues,
			bodyRegexes:  entry.BodyRegexes,
			errorRegexes: entry.ErrorRegexes,
		})
	}

	for _, entry := range raw.AuthHeaderHints {
		key := entryKey{set: "auth_header_hint", name: entry.Name}
		if err := claim(key); err != nil {
			return err
		}
		b.authHeaderHints.put(key, rawPatternEntry{
			name: entry.Name, gate: entry.Gate, pattern: entry.Pattern,
		})
	}

	for _, entry := range raw.RouteParsers {
		key := entryKey{set: "route_parser", name: entry.Name}
		if err := claim(key); err != nil {
			return err
		}
		b.routeParsers.put(key, rawRouteParserEntry{
			name: entry.Name, pattern: entry.Pattern, gate: entry.Gate,
			paramStyle: entry.ParamStyle, priority: entry.Priority,
		})
	}

	for _, entry := range raw.Bundlers {
		key := entryKey{set: "bundler", name: entry.Name}
		if err := claim(key); err != nil {
			return err
		}
		b.bundlers.put(key, rawBundlerEntry{name: entry.Name, pattern: entry.Pattern})
	}

	for _, entry := range raw.DedupParams {
		key := entryKey{set: "dedup_param", name: entry.Name}
		if err := claim(key); err != nil {
			return err
		}
		b.dedupParams.put(key, rawDedupParamEntry{name: entry.Name})
	}

	for _, entry := range raw.CookieFingerprints {
		key := entryKey{set: "cookie_fingerprint", name: entry.Name}
		if err := claim(key); err != nil {
			return err
		}
		b.cookieFingerprints.put(key, rawCookieFingerprint{
			Name: entry.Name, Pattern: entry.Pattern, Product: entry.Product,
		})
	}

	for _, entry := range raw.HeaderFingerprints {
		key := entryKey{set: "header_fingerprint", name: entry.Name}
		if err := claim(key); err != nil {
			return err
		}
		b.headerFingerprints.put(key, rawHeaderFingerprint{
			Name: entry.Name, Header: entry.Header, Pattern: entry.Pattern, Product: entry.Product,
		})
	}

	for _, entry := range raw.MailFingerprints {
		key := entryKey{set: "mail_fingerprint", name: entry.Name}
		if err := claim(key); err != nil {
			return err
		}
		b.mailFingerprints.put(key, rawMailFingerprintEntry{name: entry.Name, pattern: entry.Pattern})
	}

	for _, entry := range raw.SinkPatterns {
		key := entryKey{set: "sink_pattern", name: entry.Name}
		if err := claim(key); err != nil {
			return err
		}
		b.sinkPatterns.put(key, rawSinkPatternEntry{
			name: entry.Name, kind: entry.Kind, property: entry.Property,
			global: entry.Global, receiverObject: entry.ReceiverObject,
			firstArg: entry.FirstArg,
		})
	}

	for _, entry := range raw.Cats {
		key := entryKey{set: "cat", name: entry.Name}
		if err := claim(key); err != nil {
			return err
		}
		re, err := regexp.Compile(entry.Pattern)
		if err != nil {
			return fmt.Errorf("cat %s: compiling %q: %w", entry.Name, entry.Pattern, err)
		}
		b.cats.put(key, rawCatEntry{name: entry.Name, re: re})
	}

	for _, entry := range raw.CidrSources {
		source, err := compileCidrSource(entry)
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		previous, defined := b.cidrOrigin[source.Name]
		if defined {
			if previous.tier != tierBase || fileTier != tierOverlay {
				return fmt.Errorf(
					"%s: cidr_source %q is already defined by %q; the same source name in two overlays fails",
					name, source.Name, previous.file)
			}
			// An overlay overrides the base source by name.
		}
		b.cidrOrigin[source.Name] = origin{file: name, tier: fileTier}
		if !defined {
			b.cidrOrder = append(b.cidrOrder, source.Name)
		}
		b.cidrSources[source.Name] = source
	}
	return nil
}

// compileCidrSource validates one feed definition: required fields,
// known format, the proxy-only classification rule (proxy CIDRs are
// edge-only; customer classification through a dynamic feed would
// silently widen the crawl scope), and a cache-safe name: the name
// becomes a file name under the CIDR cache directory.
// cidrSourceNamePattern is the cache-safe shape of a feed's name: the
// name doubles as the cache file name under the CIDR cache directory
// (see compileCidrSource's doc), so anything outside lowercase letters,
// digits, and hyphens would produce an unsafe or confusing file name.
var cidrSourceNamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)

func compileCidrSource(entry rawCidrSource) (CidrSource, error) {
	if entry.Name == "" {
		return CidrSource{}, fmt.Errorf("cidr_source: name must not be empty")
	}
	if !cidrSourceNamePattern.MatchString(entry.Name) {
		return CidrSource{}, fmt.Errorf(
			"cidr_source %s: name must be lowercase letters, digits, and hyphens", entry.Name)
	}
	if entry.URL == "" {
		return CidrSource{}, fmt.Errorf("cidr_source %s: url must not be empty", entry.Name)
	}
	switch CidrFormat(entry.Format) {
	case FormatPlain, FormatAWSJSON, FormatFastlyJSON:
	default:
		return CidrSource{}, fmt.Errorf(
			"cidr_source %s: format must be plain, aws_json, or fastly_json, got %q",
			entry.Name, entry.Format)
	}
	if entry.Classification != "proxy" {
		return CidrSource{}, fmt.Errorf(
			"cidr_source %s: classification must be proxy, got %q", entry.Name, entry.Classification)
	}
	if entry.RefreshHours < 0 {
		return CidrSource{}, fmt.Errorf(
			"cidr_source %s: refresh_hours must not be negative, got %v", entry.Name, entry.RefreshHours)
	}
	return CidrSource{
		Name:         entry.Name,
		URL:          entry.URL,
		Format:       CidrFormat(entry.Format),
		Filter:       entry.Filter,
		RefreshHours: entry.RefreshHours,
	}, nil
}

// claimEntry enforces the merge rules: within one file a key may appear
// once, a key already owned by another base file or another overlay
// fails loudly, and an overlay may override any base-tier entry by key.
func claimEntry(
	claims map[entryKey]string,
	origins map[entryKey]origin,
	key entryKey,
	file string,
	fileTier tier,
) error {
	if previous, seen := claims[key]; seen {
		return fmt.Errorf("%s: duplicate %s entry %q in file %q, first seen at %q",
			file, key.set, key.name, file, previous)
	}
	claims[key] = file
	if previous, seen := origins[key]; seen {
		if previous.tier == tierBase && fileTier == tierOverlay {
			origins[key] = origin{file: file, tier: fileTier}
			return nil
		}
		return fmt.Errorf("%s: %s entry %q is already defined by %q; the same key in two files of the same tier fails",
			file, key.set, key.name, previous.file)
	}
	origins[key] = origin{file: file, tier: fileTier}
	return nil
}

func strictCheck(metadata toml.MetaData, path string) error {
	undecoded := metadata.Undecoded()
	if len(undecoded) == 0 {
		return nil
	}
	keys := make([]string, 0, len(undecoded))
	for _, key := range undecoded {
		keys = append(keys, strings.Join(key, "."))
	}
	return fmt.Errorf("%s: unknown signature keys: %s", path, strings.Join(keys, ", "))
}
