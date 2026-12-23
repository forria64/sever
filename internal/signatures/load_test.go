package signatures

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeDir(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, content := range files {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// writeBaseFiles materializes the embedded base files under dir/base,
// mirroring what config.Seed does in production.
func writeBaseFiles(t *testing.T, dir string) string {
	t.Helper()
	base, err := BaseFiles()
	if err != nil {
		t.Fatal(err)
	}
	baseDir := filepath.Join(dir, "base")
	if err := os.MkdirAll(baseDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, file := range base {
		if err := os.WriteFile(filepath.Join(baseDir, file.Name), file.Content, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// testWarnWriter adapts the test log into an io.Writer for schema
// warnings; a panicking nil writer must not mask a load failure.
type testWarnWriter struct{ t *testing.T }

func (w testWarnWriter) Write(p []byte) (int, error) {
	w.t.Helper()
	w.t.Logf("signatures warning: %s", p)
	return len(p), nil
}

// loadFrom loads the embedded base files from dir/base plus whatever
// operator overlays were written directly under dir.
func loadFrom(t *testing.T, dir string) (*Sets, error) {
	t.Helper()
	return Load(filepath.Join(dir, "base"), dir, testWarnWriter{t})
}

func TestLoadShippedDefaults(t *testing.T) {
	dir := writeBaseFiles(t, t.TempDir())
	sets, err := loadFrom(t, dir)
	if err != nil {
		t.Fatalf("Load shipped defaults: %v", err)
	}
	if len(sets.TechLiterals) == 0 || len(sets.TechRegexes) == 0 ||
		len(sets.Secrets) == 0 || len(sets.CustomFields) == 0 ||
		len(sets.Attribution) == 0 || len(sets.NonEndpointHosts) == 0 {
		t.Fatal("shipped defaults loaded with an empty set")
	}
	if len(sets.ProductSynonyms) == 0 {
		t.Fatal("shipped defaults loaded with an empty product synonym table")
	}
	if got := sets.ProductSynonyms["next"]; !containsStrings(got, "nextjs") {
		t.Fatalf("product synonym table missing next -> next.js, got %v", got)
	}
	for _, want := range []string{"www.w3.org", "example.com", "www.youtube.com",
		"staging-securetoken.sandbox.googleapis.com"} {
		if !sets.NonEndpointHosts[want] {
			t.Fatalf("non_endpoint_hosts missing %q", want)
		}
	}
}

func containsStrings(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

func TestOverlayAddsEntries(t *testing.T) {
	dir := writeBaseFiles(t, t.TempDir())
	if err := os.WriteFile(filepath.Join(dir, "20-extra.toml"), []byte(`
schema_version = 1

[[tech_literal]]
name = "example-cms"
source = "body"
mode = "any"
literals = ["example-cms-content"]
`), 0o644); err != nil {
		t.Fatal(err)
	}
	sets, err := loadFrom(t, dir)
	if err != nil {
		t.Fatalf("Load with overlay: %v", err)
	}
	found := false
	for _, literal := range sets.TechLiterals {
		if literal.Name == "example-cms" {
			found = true
		}
	}
	if !found {
		t.Fatal("overlay entry missing from loaded sets")
	}
}

// TestNoBareHexSecretBranches pins the signature-improvement contract
// from the live-target case: a secret entry whose pattern carries a
// bare hex-chunk alternation branch (no product-prefix anchor) matches
// build artifact hashes as often as real tokens, so every alternation
// branch in a shipped secret pattern must be prefixed or name-anchored.
// The historical offender was a sourcegraph rule whose bare 40-hex
// branch lit up on webpack chunk hashes in JS bundles.
func TestNoBareHexSecretBranches(t *testing.T) {
	dir := writeBaseFiles(t, t.TempDir())
	sets, err := loadFrom(t, dir)
	if err != nil {
		t.Fatalf("Load shipped defaults: %v", err)
	}
	// A bare branch is a top-level |-separated alternation member whose
	// only content is a hex character class repetition with no
	// prefix-token anchor. Split on top-level | only (parens tracked,
	// escapes skipped), then test each member.
	for _, secret := range sets.Secrets {
		src := secret.Pattern.String()
		depth := 0
		escaped := false
		branchStart := 0
		var branches []string
		for i := 0; i < len(src); i++ {
			c := src[i]
			if escaped {
				escaped = false
				continue
			}
			switch c {
			case '\\':
				escaped = true
			case '(':
				depth++
			case ')':
				depth--
			case '|':
				if depth == 0 {
					branches = append(branches, src[branchStart:i])
					branchStart = i + 1
				}
			}
		}
		branches = append(branches, src[branchStart:])
		for _, branch := range branches {
			if !isBareHexBranch(branch) {
				continue
			}
			t.Errorf("secret %q carries a bare hex alternation branch: %q",
				secret.Name, branch)
		}
	}
}

// isBareHexBranch reports whether a single alternation member is a
// bare hex run: built only from hex character classes, their
// quantifiers, boundaries, and grouping - no literal prefix token
// anchoring it to a product's token format.
func isBareHexBranch(branch string) bool {
	// Strip structural characters, then whatever remains must be
	// empty or pure hex-class scaffolding.
	stripped := strings.NewReplacer(
		"(?:", "", "(", "", ")", "",
		"\\b", "", "[a-fA-F0-9]", "", "[a-f0-9]", "",
		"{16}", "", "{40}", "", "{32}", "", "{64}", "",
		"+", "", "*", "", "?", "",
	).Replace(branch)
	return strings.TrimSpace(stripped) == ""
}

// TestVaultLegacyTokenEntropy pins the signature-improvement contract
// from the live-target case: the legacy Vault service-token branch
// once matched minified dictionary-word constants of the shape
// s.<24 PascalCase characters> as fixed-confidence secrets. The
// legacy branch now lives in its own entry, requires at least one
// digit inside the 24-character run (random base62 tokens carry one
// with ~98.5% probability; word constants almost never do), and
// grades likely instead of fixed. The hvs. service-token entry keeps
// its distinctive prefix anchor and fixed confidence.
func TestVaultLegacyTokenEntropy(t *testing.T) {
	dir := writeBaseFiles(t, t.TempDir())
	sets, err := loadFrom(t, dir)
	if err != nil {
		t.Fatalf("Load shipped defaults: %v", err)
	}
	var legacy, service *Secret
	for i := range sets.Secrets {
		switch sets.Secrets[i].Name {
		case "vault-legacy-service-token":
			legacy = &sets.Secrets[i]
		case "vault-service-token":
			service = &sets.Secrets[i]
		}
	}
	if legacy == nil {
		t.Fatal("vault-legacy-service-token entry missing from shipped defaults")
	}
	if service == nil {
		t.Fatal("vault-service-token entry missing from shipped defaults")
	}
	if legacy.Confidence != "likely" {
		t.Errorf("legacy confidence = %q, want likely", legacy.Confidence)
	}
	if service.Confidence != "fixed" {
		t.Errorf("service confidence = %q, want fixed", service.Confidence)
	}
	if !legacy.Pattern.MatchString(`token: "s.aB3dEf6hIj9kLm2nOp5qRs8t"`) {
		t.Error("legacy pattern rejects a well-shaped synthetic legacy token")
	}
	if legacy.Pattern.MatchString(`msg: "s.TooManyRequestsPerMinute"`) {
		t.Error("legacy pattern matches a dictionary-word constant")
	}
	if legacy.Pattern.MatchString(`msg: "s.abcdefghijklmnopqrstuvwxyz"`) {
		t.Error("legacy pattern matches an all-lowercase word run")
	}
	if !service.Pattern.MatchString(`token: "hvs.` + strings.Repeat("aB3", 31) + `a"`) {
		t.Error("service pattern rejects a well-shaped synthetic hvs. token")
	}
}

func TestOverlayOverridesBaseByName(t *testing.T) {
	dir := writeBaseFiles(t, t.TempDir())
	if err := os.WriteFile(filepath.Join(dir, "20-override.toml"), []byte(`
schema_version = 1

[[tech_literal]]
name = "wordpress"
source = "body"
mode = "all"
literals = ["wp-content", "wp-includes"]
`), 0o644); err != nil {
		t.Fatal(err)
	}
	sets, err := loadFrom(t, dir)
	if err != nil {
		t.Fatalf("Load with override: %v", err)
	}
	var got *TechLiteral
	for i := range sets.TechLiterals {
		if sets.TechLiterals[i].Name == "wordpress" && sets.TechLiterals[i].Source == SourceBody {
			got = &sets.TechLiterals[i]
		}
	}
	if got == nil {
		t.Fatal("wordpress entry missing")
	}
	if got.Mode != ModeAll || len(got.Literals) != 2 {
		t.Fatalf("override not applied: mode %q literals %v", got.Mode, got.Literals)
	}
}

// TestProductSynonymTable pins the loader contract for the
// product_synonym table: spellings normalize to the stored token shape,
// overlays extend the table, and empty product or cpe fields fail.
func TestProductSynonymTable(t *testing.T) {
	dir := writeBaseFiles(t, t.TempDir())
	if err := os.WriteFile(filepath.Join(dir, "20-synonyms.toml"), []byte(`
schema_version = 1

[[product_synonym]]
product = "Example CMS"
cpe = ["example_cms", "ExampleCMS"]
`), 0o644); err != nil {
		t.Fatal(err)
	}
	sets, err := loadFrom(t, dir)
	if err != nil {
		t.Fatalf("Load with synonym overlay: %v", err)
	}
	got := sets.ProductSynonyms["examplecms"]
	if len(got) != 2 || got[0] != "examplecms" {
		t.Fatalf("overlay synonym not normalized: %v", got)
	}

	if err := os.WriteFile(filepath.Join(dir, "21-empty.toml"), []byte(`
schema_version = 1

[[product_synonym]]
product = "broken"
cpe = []
`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadFrom(t, dir); err == nil || !strings.Contains(err.Error(), "cpe list must not be empty") {
		t.Fatalf("empty cpe list must fail: %v", err)
	}

	if err := os.WriteFile(filepath.Join(dir, "21-empty.toml"), []byte(`
schema_version = 1

[[product_synonym]]
product = "example-cms"
cpe = ["other"]
`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadFrom(t, dir); err == nil || !strings.Contains(err.Error(), "normalize to the same token") {
		t.Fatalf("duplicate normalized key must fail: %v", err)
	}
}

func TestDuplicateKeysAcrossOverlaysFail(t *testing.T) {
	dir := writeBaseFiles(t, t.TempDir())
	overlay := `
schema_version = 1

[[tech_literal]]
name = "operator-tool"
source = "body"
mode = "any"
literals = ["operator-tool-mark"]
`
	if err := os.WriteFile(filepath.Join(dir, "10-first.toml"), []byte(overlay), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "20-second.toml"), []byte(overlay), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := loadFrom(t, dir)
	if err == nil {
		t.Fatal("duplicate overlay names must fail")
	}
	if !strings.Contains(err.Error(), "same tier fails") {
		t.Fatalf("wrong error for overlay conflict: %v", err)
	}
}

func TestDuplicateKeysAcrossBaseFilesFail(t *testing.T) {
	dir := t.TempDir()
	baseDir := filepath.Join(dir, "base")
	if err := os.MkdirAll(baseDir, 0o755); err != nil {
		t.Fatal(err)
	}
	entry := `
schema_version = 1

[[tech_literal]]
name = "wordpress"
source = "body"
mode = "any"
literals = ["wp-content"]
`
	for _, name := range []string{"tech-literals.toml", "tech-regex.toml"} {
		if err := os.WriteFile(filepath.Join(baseDir, name), []byte(entry), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	_, err := loadFrom(t, dir)
	if err == nil {
		t.Fatal("the same key in two base files must fail")
	}
	if !strings.Contains(err.Error(), "same tier fails") {
		t.Fatalf("wrong error for base conflict: %v", err)
	}
}

func TestOverlayNamedDefaultFails(t *testing.T) {
	dir := writeBaseFiles(t, t.TempDir())
	if err := os.WriteFile(filepath.Join(dir, "default.toml"), []byte(`
schema_version = 1

[[tech_literal]]
name = "poison"
source = "body"
mode = "any"
literals = ["poison"]
`), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := loadFrom(t, dir)
	if err == nil {
		t.Fatal("an overlay named default.toml must fail")
	}
	if !strings.Contains(err.Error(), "reserved for the base seed") {
		t.Fatalf("wrong error for reserved name: %v", err)
	}
}

func TestUnknownSignatureKeysFail(t *testing.T) {
	dir := writeDir(t, map[string]string{
		"base/tech-regex.toml": `
schema_version = 1

[[tech_regex]]
name = "sample"
source = "body"
mode = "any"
pattern = [{ regex = "sample", gate = "samplev" }]
surprise = true
`,
	})
	_, err := loadFrom(t, dir)
	if err == nil {
		t.Fatal("unknown signature keys must fail")
	}
	if !strings.Contains(err.Error(), "unknown signature keys") {
		t.Fatalf("wrong error: %v", err)
	}
}

func TestInvalidRegexFails(t *testing.T) {
	dir := writeDir(t, map[string]string{
		"base/tech-regex.toml": `
schema_version = 1

[[tech_regex]]
name = "broken"
source = "body"
mode = "any"
pattern = [{ regex = "[unclosed", gate = "broken" }]
`,
	})
	_, err := loadFrom(t, dir)
	if err == nil {
		t.Fatal("invalid regex must fail")
	}
}

func TestSchemaVersionMismatchWarnsButLoads(t *testing.T) {
	dir := writeDir(t, map[string]string{
		"base/secrets.toml": `
schema_version = 99

[[secret]]
name = "example"
pattern = "example"
`,
	})
	sets, err := loadFrom(t, dir)
	if err != nil {
		t.Fatalf("schema mismatch must not fail: %v", err)
	}
	if len(sets.Secrets) != 1 {
		t.Fatalf("expected 1 secret, got %d", len(sets.Secrets))
	}
}

func TestAttributionValidation(t *testing.T) {
	_, err := loadFrom(t, writeDir(t, map[string]string{
		"base/attribution.toml": `
schema_version = 1

[[attribution]]
name = "bad-class"
cname_suffix = "example.invalid"
classification = "customer"
`,
	}))
	if err == nil || !strings.Contains(err.Error(), "platform or proxy") {
		t.Fatalf("wrong error for bad classification: %v", err)
	}

	_, err = loadFrom(t, writeDir(t, map[string]string{
		"base/attribution.toml": `
schema_version = 1

[[attribution]]
name = "no-matcher"
classification = "proxy"
`,
	}))
	if err == nil || !strings.Contains(err.Error(), "cname_suffix or ip_cidrs") {
		t.Fatalf("wrong error for missing matchers: %v", err)
	}

	_, err = loadFrom(t, writeDir(t, map[string]string{
		"base/attribution.toml": `
schema_version = 1

[[attribution]]
name = "fingerprint-no-viability"
cname_suffix = "example.invalid"
fingerprints = ["not found"]
classification = "platform"
`,
	}))
	if err == nil || !strings.Contains(err.Error(), "viability") {
		t.Fatalf("wrong error for missing viability: %v", err)
	}
}

func TestAttributionCIDRParseFailsLoudly(t *testing.T) {
	dir := writeDir(t, map[string]string{
		"base/attribution.toml": `
schema_version = 1

[[attribution]]
name = "bad-cidr"
ip_cidrs = ["not-a-cidr"]
classification = "proxy"
`,
	})
	_, err := loadFrom(t, dir)
	if err == nil {
		t.Fatal("invalid cidr must fail")
	}
}

// inertiajsPattern reconstructs the regex (bare double quotes inside
// the alternates) without a composite-literal quoting puzzle.
func inertiajsPattern() string {
	q := "\""
	return "data-page=\"[^\"]*&quot;component&quot;[^\"]*&quot;props&quot;[^\"]*&quot;url&quot;" +
		"|data-page='[^']*" + q + "component" + q + ":[^']*" + q + "props" + q +
		":[^']*" + q + "url" + q + ":" +
		"|<script[^>]*data-page=[\"'][^>]*>[^<]*" + q + "component" + q +
		":[^<]*" + q + "props" + q + ":[^<]*" + q + "url" + q + ":"
}

func TestQuotingSensitiveRegexes(t *testing.T) {
	// Pins exact regex text that TOML quoting bugs previously
	// corrupted; the corruption must never reintroduce them.
	cases := []struct {
		set     string
		name    string
		pattern string
	}{
		{"tech_regex", "cmsimple", `content=["']cmsimple(?:["'\s>])`},
		{"tech_regex", "mojoportal", `title=['"]mojoportal`},
		{"tech_regex", "mojoportal", `alt=['"]mojoportal`},
		{"tech_regex", "htmly", `href=["'][^"']*/feed/rss["']`},
		{"tech_regex", "inertiajs", inertiajsPattern()},
	}
	dir := writeBaseFiles(t, t.TempDir())
	sets, err := loadFrom(t, dir)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	for _, tc := range cases {
		found := false
		var entries []string
		switch tc.set {
		case "tech_regex":
			for _, entry := range sets.TechRegexes {
				if entry.Name != tc.name {
					continue
				}
				for _, pattern := range entry.Patterns {
					entries = append(entries, pattern.Raw)
					if pattern.Raw == tc.pattern {
						found = true
					}
				}
			}
		}
		if !found {
			t.Errorf("%s %s: pattern %q missing or corrupted; found %v",
				tc.set, tc.name, tc.pattern, entries)
		}
	}
}

// TestNonEndpointHostsOverlayRules pins the merge rules for the noise
// set: an overlay adds a group, overrides one by name, and duplicate
// group names across overlays fail.
func TestNonEndpointHostsOverlayRules(t *testing.T) {
	dir := writeBaseFiles(t, t.TempDir())
	if err := os.WriteFile(filepath.Join(dir, "20-noise.toml"), []byte(`
schema_version = 1

[[non_endpoint_host]]
name = "operator-noise"
hosts = ["vendor-cdn.example.net"]
`), 0o644); err != nil {
		t.Fatal(err)
	}
	sets, err := loadFrom(t, dir)
	if err != nil {
		t.Fatalf("Load with noise overlay: %v", err)
	}
	if !sets.NonEndpointHosts["vendor-cdn.example.net"] {
		t.Fatal("overlay noise host missing")
	}
	if !sets.NonEndpointHosts["www.w3.org"] {
		t.Fatal("base noise hosts must survive overlay adds")
	}

	dir2 := writeBaseFiles(t, t.TempDir())
	noise := `
schema_version = 1

[[non_endpoint_host]]
name = "operator-noise"
hosts = ["a.example"]

[[non_endpoint_host]]
name = "operator-noise"
hosts = ["b.example"]
`
	if err := os.WriteFile(filepath.Join(dir2, "20-noise.toml"), []byte(noise), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadFrom(t, dir2); err == nil {
		t.Fatal("duplicate noise group names across overlays must fail")
	}
}

// TestWallMarkersShipped pins the base wall-marker table: the shipped
// defaults load with their signals intact, header fields arrive
// lowercased for the case-insensitive runtime comparison.
func TestWallMarkersShipped(t *testing.T) {
	dir := writeBaseFiles(t, t.TempDir())
	sets, err := loadFrom(t, dir)
	if err != nil {
		t.Fatalf("Load shipped wall markers: %v", err)
	}
	if len(sets.WallMarkers) == 0 {
		t.Fatal("shipped defaults loaded with an empty wall marker set")
	}
	var cloudflare *WallMarker
	for i := range sets.WallMarkers {
		if sets.WallMarkers[i].Name == "cloudflare-challenge" {
			cloudflare = &sets.WallMarkers[i]
		}
	}
	if cloudflare == nil {
		t.Fatal("cloudflare-challenge marker missing from shipped defaults")
	}
	// The shipped marker keys on challenge-specific signals only:
	// ambient headers (cf-ray, server: cloudflare) and bare error
	// statuses ride on every proxied response and would starve
	// Cloudflare-fronted zones of baselines.
	if len(cloudflare.StatusCodes) != 0 {
		t.Fatalf("cloudflare marker must not key on bare statuses: %v", cloudflare.StatusCodes)
	}
	if !containsStrings(cloudflare.HeaderNames, "cf-mitigated") {
		t.Fatalf("cloudflare marker missing cf-mitigated header: %v", cloudflare.HeaderNames)
	}
	for _, name := range cloudflare.HeaderNames {
		if name == "cf-ray" {
			t.Fatal("cf-ray is ambient on every proxied response and must not be a wall signal")
		}
	}
	if len(cloudflare.HeaderValues) != 0 {
		t.Fatalf("cloudflare marker must not key on ambient header values: %v", cloudflare.HeaderValues)
	}
	if len(cloudflare.BodyRegexes) == 0 {
		t.Fatal("cloudflare marker missing body regexes")
	}
	// Legitimate third-party challenge embeds appear on real login
	// pages; a wall marker must never match them or every Turnstile or
	// captcha-protected page reads as a bot wall (live-target case).
	legitimate := []string{
		`<div class="cf-turnstile" data-sitekey="example"></div>`,
		`https://challenges.cloudflare.com/turnstile/v0/api.js`,
		`<script src="https://hcaptcha.com/1/api.js"></script>`,
		`<script src="https://www.google.com/recaptcha/api.js"></script>`,
	}
	for _, marker := range sets.WallMarkers {
		for _, re := range marker.BodyRegexes {
			for _, sample := range legitimate {
				if re.MatchString(sample) {
					t.Fatalf("wall marker %s matches legitimate embed %q", marker.Name, sample)
				}
			}
		}
	}
}

// TestWallMarkerOverlayRules pins the merge and validation contract
// for [[wall_marker]]: overlays extend the base, override by name,
// duplicate names across overlays fail, a marker with no signal fails,
// an invalid status code fails, and a non-compiling body regex fails
// startup.
func TestWallMarkerOverlayRules(t *testing.T) {
	dir := writeBaseFiles(t, t.TempDir())
	if err := os.WriteFile(filepath.Join(dir, "20-walls.toml"), []byte(`
schema_version = 1

[[wall_marker]]
name = "operator-wall"
status_codes = [503]
body_regexes = ["operator challenge page"]
`), 0o644); err != nil {
		t.Fatal(err)
	}
	sets, err := loadFrom(t, dir)
	if err != nil {
		t.Fatalf("Load with wall overlay: %v", err)
	}
	found := false
	baseSurvives := false
	for _, marker := range sets.WallMarkers {
		if marker.Name == "operator-wall" {
			found = true
		}
		if marker.Name == "cloudflare-challenge" {
			baseSurvives = true
		}
	}
	if !found {
		t.Fatal("overlay wall marker missing")
	}
	if !baseSurvives {
		t.Fatal("base wall markers must survive an overlay add")
	}

	// Override by name: the overlay's signals replace the base entry.
	dir2 := writeBaseFiles(t, t.TempDir())
	if err := os.WriteFile(filepath.Join(dir2, "20-walls.toml"), []byte(`
schema_version = 1

[[wall_marker]]
name = "cloudflare-challenge"
header_names = ["X-Operator-Wall"]
`), 0o644); err != nil {
		t.Fatal(err)
	}
	sets2, err := loadFrom(t, dir2)
	if err != nil {
		t.Fatalf("Load with wall override: %v", err)
	}
	var overridden *WallMarker
	for i := range sets2.WallMarkers {
		if sets2.WallMarkers[i].Name == "cloudflare-challenge" {
			overridden = &sets2.WallMarkers[i]
		}
	}
	if overridden == nil {
		t.Fatal("overridden marker missing")
	}
	if len(overridden.StatusCodes) != 0 || len(overridden.BodyRegexes) != 0 {
		t.Fatalf("override must replace, not merge: %+v", overridden)
	}
	if !containsStrings(overridden.HeaderNames, "x-operator-wall") {
		t.Fatalf("override header missing or not lowercased: %v", overridden.HeaderNames)
	}

	// Duplicate marker name across two overlays fails.
	dir3 := writeBaseFiles(t, t.TempDir())
	dup := `
schema_version = 1

[[wall_marker]]
name = "operator-wall"
status_codes = [503]
`
	if err := os.WriteFile(filepath.Join(dir3, "10-first.toml"), []byte(dup), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir3, "20-second.toml"), []byte(dup), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadFrom(t, dir3); err == nil {
		t.Fatal("duplicate wall marker names across overlays must fail")
	}

	// A marker with no signal fails startup.
	dir4 := writeBaseFiles(t, t.TempDir())
	if err := os.WriteFile(filepath.Join(dir4, "20-empty.toml"), []byte(`
schema_version = 1

[[wall_marker]]
name = "no-signal"
`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadFrom(t, dir4); err == nil || !strings.Contains(err.Error(), "at least one signal") {
		t.Fatalf("signal-less wall marker must fail: %v", err)
	}

	// An out-of-range status code fails startup.
	dir5 := writeBaseFiles(t, t.TempDir())
	if err := os.WriteFile(filepath.Join(dir5, "20-bad-code.toml"), []byte(`
schema_version = 1

[[wall_marker]]
name = "bad-code"
status_codes = [999]
`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadFrom(t, dir5); err == nil || !strings.Contains(err.Error(), "not a valid HTTP status") {
		t.Fatalf("invalid status code must fail: %v", err)
	}

	// A non-compiling body regex fails startup.
	dir6 := writeBaseFiles(t, t.TempDir())
	if err := os.WriteFile(filepath.Join(dir6, "20-bad-regex.toml"), []byte(`
schema_version = 1

[[wall_marker]]
name = "bad-regex"
body_regexes = ["([unclosed"]
`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadFrom(t, dir6); err == nil || !strings.Contains(err.Error(), "compiling") {
		t.Fatalf("invalid body regex must fail: %v", err)
	}
}
