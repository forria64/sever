package signatures

import (
	"net/netip"
	"regexp"
)

// Source names where a signature applies.
type Source string

const (
	SourceBody   Source = "body"
	SourceHeader Source = "header"
)

// Match modes for multi-pattern signatures.
type Mode string

const (
	ModeAny Mode = "any"
	ModeAll Mode = "all"
)

// Classification names the gate class an attribution entry claims.
type Classification string

const (
	ClassificationPlatform Classification = "platform"
	ClassificationProxy    Classification = "proxy"
)

// Viability grades a takeover candidate after the fingerprint matched.
type Viability string

const (
	ViabilityViable Viability = "viable"
	ViabilityFuzzy  Viability = "fuzzy"
)

// TechLiteral fingerprints a technology through plain substring hits.
// Product is the canonical token for version evidence this entry
// captures; Paths are path prefixes that imply the product without
// naming it (WordPress asset trees), consulted only by asset URL
// mining. Paths require Product. When several literals claim the same
// path prefix, the first entry in set order wins; keep path prefixes
// unique per product.
type TechLiteral struct {
	Name     string
	Source   Source
	Mode     Mode
	Literals []string
	Product  string
	Paths    []string
	Aliases  []AliasRef
}

// AliasRef is one product spelling an entry answers to, with the token
// the evidence resolves to. From is the spelling as captured or
// displayed; To is the canonical token stored in tech_versions. The
// pair shape is required because the correction target is usually not
// derivable from the spelling alone (docker -> engine).
type AliasRef struct {
	From string
	To   string
}

// GatedPattern is a regex with its optional gate literal. The gate
// runs before the regex as a cheap prefilter; an empty gate means the
// pattern matches ungated. Raw holds the uncompiled source for
// diagnostics. VersionGroup marks patterns whose first capture group
// carries the product version (the group-1 convention), validated at
// load by the version-shape guard.
type GatedPattern struct {
	Raw          string
	Pattern      *regexp.Regexp
	Gate         string
	VersionGroup bool
}

// TechRegex fingerprints a technology through gated regex patterns.
type TechRegex struct {
	Name     string
	Source   Source
	Mode     Mode
	Patterns []GatedPattern
	// Product is the canonical NVD/CPE product spelling for version
	// evidence this entry captures. Empty means decomposition falls
	// back to the programmatic normalizer on Name.
	Product string
	// Aliases carries the product spellings this entry's evidence may
	// answer to; the pair's To token is the stored product.
	Aliases []AliasRef
}

// Secret confidence grades, stored with each secret hit.
const (
	ConfidenceFixed       = "fixed"
	ConfidenceLikely      = "likely"
	ConfidenceSpeculative = "speculative"
	ConfidencePublic      = "public"
)

// Secret is one compiled secret shape. Previews are truncated by the
// consumer; the pattern itself never truncates.
type Secret struct {
	Name    string
	Pattern *regexp.Regexp
	// Confidence grades triage: fixed means the pattern matches a
	// complete credential shape, likely a credential prefix, and
	// speculative a generic token shape.
	Confidence string
}

// CustomField extracts a named value from pages and headers; capture
// group one carries the value.
type CustomField struct {
	Name    string
	Pattern *regexp.Regexp
	// Product is the canonical product name when the field is a
	// version selector; empty means decomposition derives it from the
	// field name (_version suffix rule) or treats the value as
	// informational.
	Product string
	// Aliases carries the free-text spellings this field's captures
	// may produce, with the product token each resolves to.
	Aliases []AliasRef
}

// AssetPattern extracts a product version from asset URLs (script,
// link, and image references). Capture group one is the version.
type AssetPattern struct {
	Name    string
	Product string
	Pattern *regexp.Regexp
	// Aliases carries the product spellings this entry's evidence may
	// answer to; the pair's To token is the stored product.
	Aliases []AliasRef
}

// APISpecPath names one well-known API documentation or spec path
// probed on crawlable hosts.
type APISpecPath struct {
	Name string
	Path string
	Kind string
}

// EnumPath is one wordlist path candidate the enum stage probes on
// crawlable hosts.
type EnumPath struct {
	Name string
	Path string
}

// HostTag names one semantic host tag and its match signals.
type HostTag struct {
	Name          string
	HostTokens    []string
	PathTokens    []string
	CNAMESuffixes []string
	Ports         []int
}

// EndpointPattern extracts an endpoint or URL literal from a bundle
// body. Capture group one is the extracted endpoint.
type EndpointPattern struct {
	Name    string
	Gate    string
	Pattern *regexp.Regexp
}

// DenialShape is one denial-response fingerprint. Classifiers require
// every populated signal class to match, with OR inside a class.
type DenialShape struct {
	Name         string
	StatusCodes  []int
	HeaderNames  []string
	HeaderValues []string
	BodyRegexes  []*regexp.Regexp
	ErrorRegexes []*regexp.Regexp
}

// AuthHeaderHint extracts one custom auth-related header name from a
// bundle body. Capture group one is the header name.
type AuthHeaderHint struct {
	Name    string
	Gate    string
	Pattern *regexp.Regexp
}

// ParamStyle selects the route-parameter summarizer a RouteParser's
// captures go through.
type ParamStyle string

const (
	// ParamStyleColon summarizes :param and * wildcard segments.
	ParamStyleColon ParamStyle = "colon"
	// ParamStyleDollar summarizes TanStack $param segments.
	ParamStyleDollar ParamStyle = "dollar"
	// ParamStyleBracket summarizes SvelteKit [param], [[param]], and
	// [...rest] spellings.
	ParamStyleBracket ParamStyle = "bracket"
	// ParamStyleNone records no parameters.
	ParamStyleNone ParamStyle = "none"
	// ParamStyleName marks a DSL that names routes rather than
	// paths: the capture becomes the conventional /name URL.
	ParamStyleName ParamStyle = "name"
)

// RouteParser is one framework's client-side route extraction rule:
// capture group one is the route (or route name for ParamStyleName),
// the gate regex is framework evidence the body must carry, and
// priority orders the first-wins cascade (lower runs first).
type RouteParser struct {
	Name     string
	Pattern  *regexp.Regexp
	Gate     *regexp.Regexp
	Style    ParamStyle
	Priority int
}

// Bundler is one JavaScript bundler fingerprint: distinctive build
// registration identifiers, not bare product words.
type Bundler struct {
	Name    string
	Pattern *regexp.Regexp
}

// CookieFingerprint matches a cookie name (case-insensitive regex) to
// a technology. The struct name is the table entry key; Product is the
// display/CVE name, normalized from the entry name when empty.
type CookieFingerprint struct {
	Name    string
	Pattern *regexp.Regexp
	Product string
}

// HeaderFingerprint matches one response header: presence when Pattern
// is nil, a value regex when set, with group one as the version.
// Header names the response header to read; it defaults to Name when
// the entry is keyed directly by its header name.
type HeaderFingerprint struct {
	Name    string
	Header  string
	Pattern *regexp.Regexp
	Product string
}

// MailFingerprint matches an MX exchange host suffix (case-insensitive
// regex) to a mail provider or gateway.
type MailFingerprint struct {
	Name    string
	Pattern *regexp.Regexp
}

// SinkKind enumerates the receiver shapes the AST walker matches.
type SinkKind string

const (
	SinkPropertyAssignment SinkKind = "property-assignment"
	SinkMethodCall         SinkKind = "method-call"
	SinkGlobalCall         SinkKind = "global-call"
	SinkConstructor        SinkKind = "constructor"
)

// SinkFirstArgString narrows a call pattern to calls whose first
// argument is a string literal, template literal, or string
// concatenation.
const SinkFirstArgString = "string"

// SinkPattern is one dangerous receiver: the kind picks the AST node
// shape, Property or Global names the receiver, and ReceiverObject
// optionally narrows a property or method entry to one object.
// FirstArg optionally narrows a call entry by its first argument's
// runtime shape.
type SinkPattern struct {
	Name           string
	Kind           SinkKind
	Property       string
	Global         string
	ReceiverObject string
	FirstArg       string
}

// Cat is one cat sighting pattern: RE2 over page content.
type Cat struct {
	Name    string
	Pattern *regexp.Regexp
}

// AttributionEntry is one row of the table the gate and takeover
// confirmation share. CNAME suffixes and IP CIDRs decide classification;
// fingerprint literals confirm takeover candidacy and platform hits.
// NXDomain marks services whose dangling state signals through DNS
// absence: an unresolvable CNAME target is itself the takeover
// evidence, no body fingerprint needed.
type AttributionEntry struct {
	Name           string
	CNAMESuffix    string
	IPCIDRs        []netip.Prefix
	Fingerprints   []string
	NXDomain       bool
	Classification Classification
	Viability      Viability
}

// WallMarker is one bot-wall fingerprint: an HTTP response matching any
// single marker is a challenge page, not application content. The
// catchall stage discards wall-consistent responses from baseline
// evidence, so a marker wrongly matching real pages only fails toward
// crawling more, never toward suppression.
type WallMarker struct {
	Name string
	// StatusCodes lists challenge status codes such as 403, 429, 503.
	StatusCodes []int
	// HeaderNames lists header names whose presence alone marks a
	// wall (cf-mitigated); compared case-insensitively.
	HeaderNames []string
	// HeaderValues lists "name: value" prefixes compared
	// case-insensitively against the raw header block.
	HeaderValues []string
	// BodyRegexes are the compiled challenge-page body patterns
	// (Just a Moment, platform error codes).
	BodyRegexes []*regexp.Regexp
}

// Sets is the fully compiled, read-only pattern state. Treat every
// field as immutable after Load returns.
type Sets struct {
	TechLiterals []TechLiteral
	TechRegexes  []TechRegex
	Secrets      []Secret
	CustomFields []CustomField
	Attribution  []AttributionEntry
	CidrSources  []CidrSource
	// AssetPatterns mine version claims out of asset URLs; curated
	// entries win over the generic fallback extractor.
	AssetPatterns []AssetPattern
	// APISpecPaths lists the well-known spec paths the spec stage
	// probes on crawlable hosts.
	APISpecPaths []APISpecPath
	// EnumPaths lists the wordlist path candidates the enum stage
	// probes on crawlable hosts.
	EnumPaths []EnumPath
	// HostTags carry the token, CNAME-suffix, and port signals that
	// derive semantic host tags.
	HostTags []HostTag
	// EndpointPatterns extract endpoint literals from bundle bodies.
	EndpointPatterns []EndpointPattern
	// DenialShapes classify denial and edge-response shapes.
	DenialShapes []DenialShape
	// AuthHeaderHints extract custom auth header names from bundles.
	AuthHeaderHints []AuthHeaderHint
	// RouteParsers extract client-side framework routes from bundle
	// bodies, first matching priority wins.
	RouteParsers []RouteParser
	// Bundlers fingerprint the bundler that produced a bundle.
	Bundlers []Bundler
	// DedupParams are the query parameter names the crawl dedup key
	// strips, alongside the hardcoded utm_ prefix rule.
	DedupParams map[string]bool
	// CookieFingerprints detect technologies from cookie names.
	CookieFingerprints []CookieFingerprint
	// HeaderFingerprints detect technologies from response headers.
	HeaderFingerprints []HeaderFingerprint
	// MailFingerprints detect mail providers from MX host suffixes.
	MailFingerprints []MailFingerprint
	// SinkPatterns declare the dangerous receivers the bundle AST
	// walker matches.
	SinkPatterns []SinkPattern
	// Cats carry the cat sighting patterns matched over page content.
	Cats []Cat
	// NonEndpointHosts carries the documentation/CDN/sandbox hosts
	// string-literal extraction filters out of the endpoint table.
	// Data, not logic: operator overlays extend it through
	// [[non_endpoint_host]] groups.
	NonEndpointHosts map[string]bool
	// WallMarkers are the bot-wall fingerprints the catchall stage
	// uses to keep challenge pages out of baseline evidence. Data,
	// not logic: operator overlays extend them through
	// [[wall_marker]] tables.
	WallMarkers []WallMarker
	// ProductSynonyms maps normalized product tokens to the normalized
	// CPE product segments NVD uses for the same software. Data, not
	// logic: operator overlays extend it through [[product_synonym]]
	// tables.
	ProductSynonyms map[string][]string
}

// Cidr formats the fetcher understands.
type CidrFormat string

const (
	// FormatPlain is one CIDR per line of text.
	FormatPlain CidrFormat = "plain"
	// FormatAWSJSON is AWS ip-ranges.json: prefixes filtered by the
	// "service" field value in Filter.
	FormatAWSJSON CidrFormat = "aws_json"
	// FormatFastlyJSON is api.fastly.com/public-ip-list: top-level
	// "addresses" and "ipv6_addresses" CIDR arrays.
	FormatFastlyJSON CidrFormat = "fastly_json"
)

// CidrSource is one dynamic provider CIDR feed definition from the
// [[cidr_source]] tables. Proxy-class only: dynamic feeds label edge
// networks, never customer scope.
type CidrSource struct {
	Name         string
	URL          string
	Format       CidrFormat
	Filter       string
	RefreshHours float64
}
