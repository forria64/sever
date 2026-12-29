// Version evidence lives here: decomposition of captured tech
// versions, custom field version selectors, and asset URL claims into
// product/version pairs for the tech_versions table. One home owns the
// product-resolution rule (inline product, normalizer fallback,
// folded alias pairs) so no extraction path can bypass it.
package extract

import (
	"regexp"
	"sort"
	"strings"

	"github.com/forria64/sever/internal/signatures"
	"github.com/forria64/sever/internal/store"
)

// Source labels stored in tech_versions.source.
const (
	TechVersionSourceTechRegex   = "tech_regex"
	TechVersionSourceCustomField = "custom_field"
	TechVersionSourceAssetURL    = "asset_url"
)

// versionFieldNames are the known selector-name captures that are
// informational evidence, never CVE products via the suffix rule:
// their values label triage context (server headers, build ids, theme
// names). Their decomposition, when any, runs through the folded
// field-level free-text path instead.
var versionFieldNames = map[string]bool{
	"powered_by_value":  true,
	"generator_pattern": true,
	"build_id":          true,
	"wp_rest_namespace": true,
	"server_value":      true,
	"x_generator_value": true,
	"version_pattern":   true,
	"shopify_theme":     true,
}

// NormalizeProductName lowercases a display name and kebab-cases its
// spaces into the fallback product token. The inline product field is
// always preferred; this normalizer is the unaliased fallback.
func NormalizeProductName(name string) string {
	lowered := strings.ToLower(strings.TrimSpace(name))
	return strings.ReplaceAll(lowered, " ", "-")
}

// NormalizeVersion strips the optional v prefix and keeps the leading
// run of digits and dots, so "v1.2.3" and " 1.2.3-beta" both land as
// "1.2.3". No digits means the evidence carries no version.
func NormalizeVersion(value string) string {
	trimmed := strings.TrimSpace(value)
	trimmed = strings.TrimPrefix(trimmed, "v")
	trimmed = strings.TrimPrefix(trimmed, "V")
	end := 0
	for end < len(trimmed) &&
		(trimmed[end] >= '0' && trimmed[end] <= '9' || trimmed[end] == '.') {
		end++
	}
	return strings.Trim(trimmed[:end], ".")
}

// VersionShape classifies a normalized version: "full" for x.y.z and
// longer, "partial" for x.y, "bare" for a lone x. Partials and bares
// feed range matching by decision; empty means unpinnable evidence.
func VersionShape(version string) string {
	if version == "" {
		return ""
	}
	parts := strings.Split(version, ".")
	for _, part := range parts {
		if part == "" {
			return ""
		}
		for _, r := range part {
			if r < '0' || r > '9' {
				return ""
			}
		}
	}
	switch len(parts) {
	case 1:
		return "bare"
	case 2:
		return "partial"
	default:
		return "full"
	}
}

// DecomposeTechLabel turns one captured tech-regex version into a
// tech_versions row. The entry's inline product wins when present;
// otherwise the entry name normalizes. False means no usable pair.
func DecomposeTechLabel(entryName, product, captured string) (store.TechVersion, bool) {
	resolved := product
	if resolved == "" {
		resolved = NormalizeProductName(entryName)
	}
	return fromParts(resolved, NormalizeVersion(captured))
}

// DecomposeCustomField turns one captured custom field value into a
// tech_versions row when the evidence is version evidence: an inline
// product, a <product>_version-shaped field name, or a free-text
// Product/version value that resolves through the field-level alias
// pairs. Everything else stays informational in custom_fields only.
func DecomposeCustomField(fieldName, product, value string, aliases map[string]string) (store.TechVersion, bool) {
	if product != "" {
		return fromParts(product, NormalizeVersion(value))
	}
	// Selector names are never products: the set keeps them out of the
	// suffix rule even when a renamed field collides.
	if name, shaped := versionSuffix(fieldName); shaped && !versionFieldNames[fieldName] {
		return fromParts(NormalizeProductName(name), NormalizeVersion(value))
	}
	return decomposeFreeText(value, aliases)
}

// versionSuffix strips the version-selector suffix from a field name;
// both <product>_version and <product>_ver decompose by rule.
func versionSuffix(name string) (string, bool) {
	if rest, ok := strings.CutSuffix(name, "_version"); ok && rest != "" {
		return rest, true
	}
	if rest, ok := strings.CutSuffix(name, "_ver"); ok && rest != "" {
		return rest, true
	}
	return "", false
}

// decomposeFreeText resolves a Product/version display value
// ("Express/4.18.2", "PHP/8.2.1") through the folded alias pairs. A
// token no pair claims stays informational: free-text identity
// guesses feed garbage products to NVD.
func decomposeFreeText(value string, aliases map[string]string) (store.TechVersion, bool) {
	token, rest, found := strings.Cut(value, "/")
	if !found {
		return store.TechVersion{}, false
	}
	product, ok := aliases[strings.ToLower(strings.TrimSpace(token))]
	if !ok || product == "" {
		return store.TechVersion{}, false
	}
	return fromParts(product, NormalizeVersion(rest))
}

func fromParts(product, version string) (store.TechVersion, bool) {
	if product == "" || VersionShape(version) == "" {
		return store.TechVersion{}, false
	}
	return store.TechVersion{Product: product, Version: version}, true
}

// FreeTextAliases flattens every custom field's alias pair list into
// one free-text lookup map; keys are lowercased spellings. The four
// product-carrying selector fields carry identical lists, so the
// union reproduces the folded table exactly.
func FreeTextAliases(sets *signatures.Sets) map[string]string {
	aliases := make(map[string]string)
	for _, field := range sets.CustomFields {
		for _, ref := range field.Aliases {
			aliases[strings.ToLower(ref.From)] = ref.To
		}
	}
	return aliases
}

// AssetVersionHit is one version claim mined from an asset URL.
type AssetVersionHit struct {
	Product string
	Version string
}

// verQueryPattern captures the version in ?ver=, &ver=, and ?v=
// asset references.
var verQueryPattern = regexp.MustCompile(`(?i)[?&](?:ver|v)=([0-9][0-9.]*)`)

// namedVersionPattern captures the token run immediately before a
// version in asset file names: jquery-3.6.0.min.js, bootstrap/5.3.0/.
// The prefix is resolved through the product name index, so invented
// prefixes (copyright years, changelog dates) never produce rows.
// Display names enter through the name-adjacent path, where the
// index's folded alias pairs resolve spellings the entry names do not
// carry.
var namedVersionPattern = regexp.MustCompile(`(?i)([a-z][a-z0-9_.-]{1,40}?)[-/@_.]v?([0-9][0-9.]*)`)

// ExtractAssetVersions mines product/version pairs from asset URL
// shapes in body text. Curated asset patterns run first and own the
// URLs they match: the generic fallback then covers ver-style queries
// (resolved through the literals' paths entries, then display names) and
// name-adjacent versions (resolved through the display name index),
// but skips tokens a curated pattern already claimed - otherwise a
// plugin asset under wp-content would claim its version twice, once
// for the plugin and once for wordpress. Generic ver= claims need a
// dotted shape: cache busters and epoch timestamps are not versions.
// maxMatches caps the returned pairs and skipped counts unique pairs
// beyond the cap. A non-positive maxMatches disables the extractor: no
// hits and zero skipped.
func ExtractAssetVersionsCounted(body []byte, sets *signatures.Sets, maxMatches int) ([]AssetVersionHit, int) {
	if maxMatches <= 0 {
		return nil, 0
	}
	text := string(body)
	seen := map[string]bool{}
	var hits []AssetVersionHit
	skipped := 0
	add := func(product, version string) {
		version = NormalizeVersion(version)
		if product == "" || VersionShape(version) == "" {
			return
		}
		key := product + "\x00" + version
		if seen[key] {
			return
		}
		seen[key] = true
		if len(hits) >= maxMatches {
			skipped++
			return
		}
		hits = append(hits, AssetVersionHit{Product: product, Version: version})
	}

	// Curated patterns claim the spans they matched, not just the
	// version: the same URL must not feed the generic paths. A pattern
	// without a capture group (or with an unmatched one) still claims
	// its span, so both generic paths stay suppressed. The claim list
	// is bounded by the cap plus the skip window and merged before the
	// generic paths query it.
	claimBudget := maxMatches + countedSkipWindow
	var claimed [][2]int
	for _, pattern := range sets.AssetPatterns {
		if len(claimed) >= claimBudget || skipped >= countedSkipWindow {
			break
		}
		forEachMatch(pattern.Pattern, text, func(loc []int) bool {
			if len(loc) < 2 {
				return true
			}
			claimed = append(claimed, [2]int{loc[0], loc[1]})
			if len(loc) >= 4 && loc[2] >= 0 && loc[3] >= 0 {
				add(pattern.Product, text[loc[2]:loc[3]])
			}
			return len(claimed) < claimBudget && skipped < countedSkipWindow
		})
	}
	claimed = mergeClaimSpans(claimed)

	names := productNameIndex(sets)
	if skipped < countedSkipWindow {
		forEachMatch(namedVersionPattern, text, func(loc []int) bool {
			if len(loc) < 6 || loc[2] < 0 || loc[3] < 0 || loc[4] < 0 || loc[5] < 0 {
				return true
			}
			// The curated-claim skip covers the name-adjacent path too:
			// a plugin asset under a claimed URL must not add a second
			// row.
			if overlapsClaim(claimed, loc[0], loc[1]) {
				return true
			}
			version := text[loc[4]:loc[5]]
			if !strings.Contains(version, ".") {
				// The ver= path already rejects undotted values: a bare
				// number beside a name is a year, a cache buster, or a
				// branch tag (signal-2024), not a version. The name path
				// holds the same line.
				return true
			}
			add(names[strings.ToLower(text[loc[2]:loc[3]])], version)
			return skipped < countedSkipWindow
		})
	}
	if skipped < countedSkipWindow {
		forEachMatch(verQueryPattern, text, func(loc []int) bool {
			if len(loc) < 4 || loc[2] < 0 || loc[3] < 0 {
				return true
			}
			// The token expands from the match's own position: two assets
			// sharing a ver= string resolve against their own URLs, not
			// the first occurrence of the matched substring.
			start := loc[0]
			token := urlTokenAround(text, start)
			if overlapsClaim(claimed, tokenStart(text, start), tokenEnd(text, start)) {
				return true
			}
			version := text[loc[2]:loc[3]]
			if !strings.Contains(version, ".") {
				// Cache busters and epoch timestamps are not versions.
				return true
			}
			add(assetQueryProduct(token, sets, names), version)
			return skipped < countedSkipWindow
		})
	}
	return hits, skipped
}

// ExtractAssetVersions mines product/version pairs from asset URL
// shapes in body text. Curated asset patterns run first and own the
// URLs they match: the generic fallback then covers ver-style queries
// (resolved through the literals' paths entries, then display names) and
// name-adjacent versions (resolved through the display name index),
// but skips tokens a curated pattern already claimed - otherwise a
// plugin asset under wp-content would claim its version twice, once
// for the plugin and once for wordpress. Generic ver= claims need a
// dotted shape: cache busters and epoch timestamps are not versions.
// maxMatches caps the returned pairs and skipped counts unique pairs
// beyond the cap.
func ExtractAssetVersions(body []byte, sets *signatures.Sets, maxMatches int) []AssetVersionHit {
	hits, _ := ExtractAssetVersionsCounted(body, sets, maxMatches)
	return hits
}

// mergeClaimSpans sorts and merges overlapping or adjacent claimed
// spans so generic-path overlap checks stay logarithmic.
func mergeClaimSpans(claimed [][2]int) [][2]int {
	if len(claimed) < 2 {
		return claimed
	}
	sort.Slice(claimed, func(i, j int) bool {
		if claimed[i][0] != claimed[j][0] {
			return claimed[i][0] < claimed[j][0]
		}
		return claimed[i][1] < claimed[j][1]
	})
	merged := make([][2]int, 0, len(claimed))
	for _, span := range claimed {
		if len(merged) == 0 {
			merged = append(merged, span)
			continue
		}
		last := &merged[len(merged)-1]
		if span[0] <= last[1] {
			if span[1] > last[1] {
				last[1] = span[1]
			}
			continue
		}
		merged = append(merged, span)
	}
	return merged
}

// overlapsClaim reports whether [start, end) intersects any claimed
// curated span. claimed is sorted and merged.
func overlapsClaim(claimed [][2]int, start, end int) bool {
	if start >= end || len(claimed) == 0 {
		return false
	}
	index := sort.Search(len(claimed), func(i int) bool { return claimed[i][1] > start })
	return index < len(claimed) && claimed[index][0] < end
}

// tokenStart expands backwards from index to the URL token boundary.
func tokenStart(text string, index int) int {
	start := index
	for start > 0 && isTokenChar(rune(text[start-1])) {
		start--
	}
	return start
}

// tokenEnd expands forwards from index to the URL token boundary.
func tokenEnd(text string, index int) int {
	end := index
	for end < len(text) && isTokenChar(rune(text[end])) {
		end++
	}
	return end
}

// urlTokenAround expands the URL-ish run containing the byte at index
// of the ver match, so product resolution sees the full reference.
func urlTokenAround(text string, index int) string {
	if index < 0 {
		return ""
	}
	return text[tokenStart(text, index):tokenEnd(text, index)]
}

// isTokenChar decides the URL-ish run boundaries in body text.
func isTokenChar(r rune) bool {
	switch {
	case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		return true
	}
	switch r {
	case '/', '.', '-', '_', '?', '&', '=', '@', ':', '#', '%', '+', '~':
		return true
	}
	return false
}

// assetQueryProduct resolves the product behind a ?ver= reference
// through the literals' paths entries (with the unowned-path
// carve-outs). A paths entry matches as a substring of the token, not
// a strict prefix: the entries are path fragments
// ("/wp-content/plugins/woocommerce/"), and the unowned-path
// carve-outs plus the display-name contains-loop exclusion exist
// because substring matching over names is unsound. Display names
// enter through the name-adjacent version path instead, where the
// prefix is exact. names is the caller's prebuilt product name index;
// the ver= loop runs per token, so the index is built once per
// ExtractAssetVersions.
func assetQueryProduct(token string, sets *signatures.Sets, names map[string]string) string {
	return productForURLPathNamed(token, sets, names)
}

// ProductForURLPath resolves an asset URL's product through the
// path prefixes literals declare (paths), the only home for path
// shapes that imply a product without naming it. Carve-outs keep the
// claim honest:
//   - a WordPress plugin or theme path (/wp-content/plugins/<slug>/,
//     /themes/<slug>/) names the plugin, not the platform: without a
//     curated pattern or display name for that slug the claim would
//     invent a bogus wordpress version, so those paths produce nothing.
//   - /wp-includes/js/dist/ ships vendored third-party libs (wp-polyfill
//     and friends) whose versions are the library's, not core's, so the
//     path claim is skipped there too.
//   - a file whose base name is itself a known product asset
//     (/wp-includes/js/jquery/jquery.min.js, underscore.min.js,
//     jquery-migrate.min.js) is owned by that product even on a
//     platform-managed path: the vendored copy's ver= is the library's.
func ProductForURLPath(reference string, sets *signatures.Sets) string {
	return productForURLPathNamed(reference, sets, productNameIndex(sets))
}

func productForURLPathNamed(reference string, sets *signatures.Sets, names map[string]string) string {
	lowered := strings.ToLower(reference)
	// Known file names own their version before the vendored-path rule:
	// a recognized library name is positive ownership evidence even on a
	// path that would otherwise be unowned.
	if product := fileNameOwner(lowered, names); product != "" {
		return product
	}
	if unownedAssetPath(lowered) {
		return ""
	}
	for _, literal := range sets.TechLiterals {
		for _, pattern := range literal.Paths {
			if strings.Contains(lowered, strings.ToLower(pattern)) {
				return literal.Product
			}
		}
	}
	return ""
}

// fileNameOwner matches the URL's base file name against known product
// asset names (jquery.min.js, underscore.min.js, jquery-migrate.min.js)
// so a vendored library copy on a platform path keeps its own product.
// names is the prebuilt product name index.
func fileNameOwner(lowered string, names map[string]string) string {
	base := lowered
	if idx := strings.LastIndexAny(base, "?#"); idx >= 0 {
		base = base[:idx]
	}
	slash := strings.LastIndex(base, "/")
	if slash >= 0 {
		base = base[slash+1:]
	}
	if base == "" || !strings.Contains(base, ".") {
		return ""
	}
	if product, ok := names[base]; ok {
		return product
	}
	// jquery-migrate.min.js and friends carry the display name before
	// the min/dev suffix. The stem may also drop a trailing qualifier
	// (underscore.min.js vs the underscore-js entry name), so try
	// progressively shorter dash segments too.
	if stem, _, ok := strings.Cut(base, "."); ok {
		if product, ok := names[stem]; ok {
			return product
		}
		for {
			if dash := strings.LastIndex(stem, "-"); dash > 0 {
				stem = stem[:dash]
				if product, ok := names[stem]; ok {
					return product
				}
				continue
			}
			break
		}
	}
	return ""
}

// unownedAssetPath reports whether the reference sits under a path
// whose version belongs to a component other than the platform the
// alias pattern claims. Inside /wp-includes/js/ only core-named assets
// carry the core version: files not prefixed with "wp-" are vendored
// third-party libraries (jquery, underscore, clipboard, zxcvbn) whose
// ver= is the library's. /wp-content/uploads/ is operator content
// (cache busters on plugin data files like wpo-plugins-tables-list.json),
// never platform-version evidence.
func unownedAssetPath(lowered string) bool {
	if strings.Contains(lowered, "/wp-content/plugins/") ||
		strings.Contains(lowered, "/wp-content/themes/") ||
		strings.Contains(lowered, "/wp-content/uploads/") ||
		strings.Contains(lowered, "/wp-includes/js/dist/") {
		return true
	}
	if idx := strings.Index(lowered, "/wp-includes/js/"); idx >= 0 {
		base := lowered[idx+len("/wp-includes/js/"):]
		if slash := strings.Index(base, "/"); slash >= 0 {
			base = base[:slash]
		}
		if q := strings.IndexAny(base, "?#"); q >= 0 {
			base = base[:q]
		}
		if !strings.HasPrefix(base, "wp-") && base != "wp-emoji-release.min.js" {
			return true
		}
	}
	return false
}

// productNameIndex maps lowercased display names (entry names,
// declared product values, and folded alias spellings) to their
// resolved product token. Alias pairs are applied after the name
// loops, so a pair's To token wins over the name-derived one: the
// pair is the correction the index exists to apply.
func productNameIndex(sets *signatures.Sets) map[string]string {
	names := make(map[string]string)
	for _, literal := range sets.TechLiterals {
		product := literal.Product
		if product == "" {
			product = NormalizeProductName(literal.Name)
		}
		names[strings.ToLower(literal.Name)] = product
	}
	for _, entry := range sets.TechRegexes {
		product := entry.Product
		if product == "" {
			product = NormalizeProductName(entry.Name)
		}
		names[strings.ToLower(entry.Name)] = product
	}
	for _, entry := range sets.TechRegexes {
		if entry.Product != "" {
			names[strings.ToLower(entry.Product)] = entry.Product
		}
	}
	for _, field := range sets.CustomFields {
		if field.Product != "" {
			names[strings.ToLower(field.Product)] = field.Product
		}
	}
	for _, entry := range sets.TechLiterals {
		for _, ref := range entry.Aliases {
			names[strings.ToLower(ref.From)] = ref.To
		}
	}
	for _, entry := range sets.TechRegexes {
		for _, ref := range entry.Aliases {
			names[strings.ToLower(ref.From)] = ref.To
		}
	}
	for _, entry := range sets.AssetPatterns {
		for _, ref := range entry.Aliases {
			names[strings.ToLower(ref.From)] = ref.To
		}
	}
	return names
}
