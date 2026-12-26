package signatures

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGroupOneGuardAcceptsVersionShapes(t *testing.T) {
	dir := writeDir(t, map[string]string{
		"base/tech-regex.toml": `
schema_version = 1

[[tech_regex]]
name = "sample"
source = "body"
mode = "any"
pattern = [
  { regex = '<h1>samplecms([ 0-9.]+)</h1>', gate = "<h1>samplecms" },
  { regex = 'sample\s+(v[0-9.]+)', gate = "samplev" },
  { regex = 'sample-(\d+\.\d+\.\d+)', gate = "sample-" },
  { regex = 'sample/(?:[^"]+)/x-(\d+)', gate = "sample/" },
]
`,
	})
	sets, err := loadFrom(t, dir)
	if err != nil {
		t.Fatalf("version-shaped group 1 must load: %v", err)
	}
	entry := sets.TechRegexes[0]
	if len(entry.Patterns) != 4 {
		t.Fatalf("pattern count %d, want 4", len(entry.Patterns))
	}
	for i, pattern := range entry.Patterns {
		if !pattern.VersionGroup {
			t.Fatalf("pattern %d: VersionGroup not set", i)
		}
	}
}

func TestGroupOneGuardRejectsNonVersionCaptures(t *testing.T) {
	cases := map[string]string{
		"any-char capture":  `<!-- powerd by sample (.*) -->`,
		"word capture":      `<title>sample (\w+) slug</title>`,
		"negated class":     `content="sample([^"]+)"`,
		"letters in branch": `set-cookie: (sample|other)`,
	}
	for name, regex := range cases {
		dir := writeDir(t, map[string]string{
			"base/tech-regex.toml": `
schema_version = 1

[[tech_regex]]
name = "sample"
source = "body"
mode = "any"
pattern = [{ regex = '` + regex + `', gate = "samplev" }]
`,
		})
		_, err := loadFrom(t, dir)
		if err == nil {
			t.Fatalf("%s: must fail the group-1 guard", name)
		}
		if !strings.Contains(err.Error(), "group 1 is not version-shaped") ||
			!strings.Contains(err.Error(), "sample") {
			t.Fatalf("%s: wrong guard error: %v", name, err)
		}
	}
}

func TestGroupOneGuardToleratesEmptyCaptures(t *testing.T) {
	// The alternation-tolerant rule: a pattern that captures the
	// version on one branch only passes when every non-empty capture
	// is version-shaped.
	dir := writeDir(t, map[string]string{
		"base/tech-regex.toml": `
schema_version = 1

[[tech_regex]]
name = "alternating"
source = "body"
mode = "any"
pattern = [{ regex = 'alternating|alternating\s+(v[0-9.]+)|<title>alternating cms', gate = "<title>alternating cms" }]
`,
	})
	sets, err := loadFrom(t, dir)
	if err != nil {
		t.Fatalf("one-branch capture must load: %v", err)
	}
	if !sets.TechRegexes[0].Patterns[0].VersionGroup {
		t.Fatal("VersionGroup not set on the capturing alternative")
	}
}

func TestInlineProductFieldPropagates(t *testing.T) {
	dir := writeDir(t, map[string]string{
		"base/tech-regex.toml": `
schema_version = 1

[[tech_regex]]
name = "samplecms"
source = "header"
mode = "any"
product = "sample_cms"
pattern = [{ regex = 'x-sample: (\d+\.\d+)', gate = "x-sample:" }]

[[custom_field]]
name = "sample_version"
product = "sample_cms"
pattern = 'sample version (\d+\.\d+)'
`,
	})
	sets, err := loadFrom(t, dir)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got := sets.TechRegexes[0].Product; got != "sample_cms" {
		t.Fatalf("tech_regex product %q, want sample_cms", got)
	}
	if got := sets.CustomFields[0].Product; got != "sample_cms" {
		t.Fatalf("custom_fields product %q, want sample_cms", got)
	}
}

func TestInlineProductFieldValidated(t *testing.T) {
	dir := writeDir(t, map[string]string{
		"base/tech-regex.toml": `
schema_version = 1

[[custom_field]]
name = "sample_version"
product = " "
pattern = 'sample version (\d+\.\d+)'
`,
	})
	_, err := loadFrom(t, dir)
	if err == nil || !strings.Contains(err.Error(), "product must not be empty") {
		t.Fatalf("whitespace-only product must fail: %v", err)
	}
}

func TestAssetPatternsLoad(t *testing.T) {
	dir := writeDir(t, map[string]string{
		"base/tech-regex.toml": `
schema_version = 1

[[asset_pattern]]
name = "sample-cdn"
product = "sample"
pattern = 'cdn\.example\.com/sample@([\d.]+)/'
`,
	})
	sets, err := loadFrom(t, dir)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(sets.AssetPatterns) != 1 {
		t.Fatalf("asset patterns %d, want 1", len(sets.AssetPatterns))
	}
	pattern := sets.AssetPatterns[0]
	if pattern.Product != "sample" || pattern.Name != "sample-cdn" {
		t.Fatalf("wrong asset pattern: %+v", pattern)
	}
	if !pattern.Pattern.MatchString("https://cdn.example.com/sample@1.2.3/x.js") {
		t.Fatal("asset pattern does not match its own shape")
	}
}

func TestAssetPatternValidation(t *testing.T) {
	dir := writeDir(t, map[string]string{
		"base/tech-regex.toml": `
schema_version = 1

[[asset_pattern]]
name = "sample-cdn"
product = "sample"
pattern = "[unclosed"
`,
	})
	if _, err := loadFrom(t, dir); err == nil {
		t.Fatal("invalid asset pattern regex must fail")
	}

	dir = writeDir(t, map[string]string{
		"base/tech-regex.toml": `
schema_version = 1

[[asset_pattern]]
name = "sample-cdn"
product = " "
pattern = 'sample@([\d.]+)/'
`,
	})
	_, err := loadFrom(t, dir)
	if err == nil || !strings.Contains(err.Error(), "product must not be empty") {
		t.Fatalf("whitespace-only asset product must fail: %v", err)
	}
}

func TestHeaderFingerprintGuardRejectsWideCapture(t *testing.T) {
	dir := writeDir(t, map[string]string{
		"base/header-fingerprints.toml": `
schema_version = 1

[[header_fingerprint]]
name = "sample"
pattern = '^(.+)$'
product = "sample"
`,
	})
	_, err := loadFrom(t, dir)
	if err == nil || !strings.Contains(err.Error(), "group 1 is not version-shaped") {
		t.Fatalf("wide header capture must fail the group-1 guard: %v", err)
	}
}

func TestCookieFingerprintRejectsBareSessionWord(t *testing.T) {
	dir := writeDir(t, map[string]string{
		"base/cookie-fingerprints.toml": `
schema_version = 1

[[cookie_fingerprint]]
name = "sample"
pattern = 'session'
`,
	})
	_, err := loadFrom(t, dir)
	if err == nil || !strings.Contains(err.Error(), "bare session-word") {
		t.Fatalf("bare session-word cookie pattern must fail: %v", err)
	}
}

func TestAliasFieldLoadsAcrossEntryKinds(t *testing.T) {
	dir := writeDir(t, map[string]string{
		"base/tech-regex.toml": `
schema_version = 1

[[tech_literal]]
name = "sample"
source = "body"
mode = "any"
product = "sample"
literals = ["samplev"]
aliases = [
  { from = "Sample", to = "sample" },
]

[[tech_regex]]
name = "samplecms"
source = "body"
mode = "any"
product = "samplecms"
pattern = [{ regex = 'x-sample: (\d+\.\d+)', gate = "x-sample:" }]
aliases = [
  { from = "Sample CMS", to = "samplecms" },
]

[[asset_pattern]]
name = "sample-cdn"
product = "sample"
pattern = 'cdn\.example\.com/sample@([\d.]+)/'
aliases = [
  { from = "sample", to = "sample" },
]

[[custom_field]]
name = "sample_value"
pattern = '(?i)x-sample:\s*(\S[^\r\n]{0,80})'
aliases = [
  { from = "Sample", to = "sample" },
]
`,
	})
	sets, err := loadFrom(t, dir)
	if err != nil {
		t.Fatalf("Load with alias pairs: %v", err)
	}
	if got := sets.TechLiterals[0].Aliases; len(got) != 1 || got[0].From != "Sample" || got[0].To != "sample" {
		t.Fatalf("literal aliases: %+v", got)
	}
	if got := sets.TechRegexes[0].Aliases; len(got) != 1 || got[0].To != "samplecms" {
		t.Fatalf("regex aliases: %+v", got)
	}
	if got := sets.AssetPatterns[0].Aliases; len(got) != 1 || got[0].To != "sample" {
		t.Fatalf("asset aliases: %+v", got)
	}
	if got := sets.CustomFields[0].Aliases; len(got) != 1 || got[0].To != "sample" {
		t.Fatalf("custom field aliases: %+v", got)
	}
}

func TestOverlayReplacesSelectorAliasList(t *testing.T) {
	dir := writeBaseFiles(t, t.TempDir())
	overlay := `
schema_version = 1

[[custom_field]]
name = "powered_by_value"
pattern = '(?i)x-powered-by:\s*(\S[^\r\n]{0,80})'
aliases = [
  { from = "Operators CMS", to = "operators-cms" },
]
`
	if err := os.WriteFile(filepath.Join(dir, "20-aliases.toml"), []byte(overlay), 0o644); err != nil {
		t.Fatal(err)
	}
	sets, err := loadFrom(t, dir)
	if err != nil {
		t.Fatalf("Load with selector override: %v", err)
	}
	for _, field := range sets.CustomFields {
		if field.Name != "powered_by_value" {
			continue
		}
		if len(field.Aliases) != 1 || field.Aliases[0].From != "Operators CMS" {
			t.Fatalf("whole-entry replace failed: %+v", field.Aliases)
		}
	}
}

func TestProductAliasTableRejected(t *testing.T) {
	dir := writeBaseFiles(t, t.TempDir())
	overlay := `
schema_version = 1

[[product_alias]]
from = "Sample"
to = "sample"
`
	if err := os.WriteFile(filepath.Join(dir, "20-alias.toml"), []byte(overlay), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := loadFrom(t, dir)
	if err == nil || !strings.Contains(err.Error(), "unknown signature keys") {
		t.Fatalf("the retired alias table must fail as unknown keys: %v", err)
	}
}

func TestAliasRefsValidated(t *testing.T) {
	duplicateFixture := "aliases = [\n  { from = \"Sample\", to = \"a\" },\n  { from = \"Sample\", to = \"b\" },\n]"
	cases := map[string][2]string{
		"empty from":     {`aliases = [ { from = "", to = "sample" } ]`, "from must not be empty"},
		"empty to":       {`aliases = [ { from = "Sample", to = "" } ]`, "needs a non-empty to"},
		"duplicate from": {duplicateFixture, "duplicate alias from"},
	}
	for name, tc := range cases {
		dir := writeDir(t, map[string]string{
			"base/tech-regex.toml": `
schema_version = 1

[[tech_literal]]
name = "sample"
source = "body"
mode = "any"
product = "sample"
literals = ["samplev"]
` + tc[0] + `
`,
		})
		_, err := loadFrom(t, dir)
		if err == nil {
			t.Fatalf("%s: must fail alias validation", name)
		}
		if !strings.Contains(err.Error(), tc[1]) {
			t.Fatalf("%s: wrong error: %v", name, err)
		}
	}
}

func TestLiteralPathsRequireProduct(t *testing.T) {
	dir := writeDir(t, map[string]string{
		"base/tech-regex.toml": `
schema_version = 1

[[tech_literal]]
name = "sample"
source = "body"
mode = "any"
literals = ["samplev"]
paths = ["/sample-assets/"]
`,
	})
	_, err := loadFrom(t, dir)
	if err == nil || !strings.Contains(err.Error(), "paths requires product") {
		t.Fatalf("paths without product must fail: %v", err)
	}
}

func TestLiteralPathsValidated(t *testing.T) {
	dir := writeDir(t, map[string]string{
		"base/tech-regex.toml": `
schema_version = 1

[[tech_literal]]
name = "sample"
source = "body"
mode = "any"
product = "sample"
literals = ["samplev"]
paths = ["  "]
`,
	})
	_, err := loadFrom(t, dir)
	if err == nil || !strings.Contains(err.Error(), "paths entries must not be empty") {
		t.Fatalf("empty path entry must fail: %v", err)
	}
}

// TestShippedAliasFold pins concrete folded spellings against the
// shipped base: the selector fields carry the whole table, entry homes
// carry their own corrections, and the WordPress literal owns its
// path prefixes.
func TestShippedAliasFold(t *testing.T) {
	dir := writeBaseFiles(t, t.TempDir())
	sets, err := loadFrom(t, dir)
	if err != nil {
		t.Fatalf("Load shipped defaults: %v", err)
	}

	wantSelector := map[string]string{
		"express": "express", "apache": "apache_httpd", "tomcat": "apache_tomcat",
		"ruby-on-rails": "rails", "docker": "engine", "node-js": "node.js",
		"wordpress": "wordpress",
	}
	gotSelector := map[string]string{}
	for _, field := range sets.CustomFields {
		if field.Name != "powered_by_value" {
			continue
		}
		if len(field.Aliases) != 125 {
			t.Fatalf("selector list carries %d pairs, want 125", len(field.Aliases))
		}
		for _, ref := range field.Aliases {
			gotSelector[strings.ToLower(ref.From)] = ref.To
		}
	}
	for from, to := range wantSelector {
		if gotSelector[from] != to {
			t.Fatalf("selector spelling %q missing or wrong: got %q want %q",
				from, gotSelector[from], to)
		}
	}

	for _, literal := range sets.TechLiterals {
		switch literal.Name {
		case "adobe-coldfusion":
			if len(literal.Aliases) != 1 ||
				literal.Aliases[0].From != "adobe-coldfusion" ||
				literal.Aliases[0].To != "coldfusion" {
				t.Fatalf("adobe-coldfusion aliases: %+v", literal.Aliases)
			}
		case "d3":
			if len(literal.Aliases) != 1 ||
				literal.Aliases[0].From != "d3" || literal.Aliases[0].To != "d3.js" {
				t.Fatalf("d3 aliases: %+v", literal.Aliases)
			}
		case "wordpress":
			if literal.Product != "wordpress" {
				t.Fatalf("wordpress product %q", literal.Product)
			}
			if len(literal.Paths) != 2 {
				t.Fatalf("wordpress paths %v", literal.Paths)
			}
		}
	}

	for _, entry := range sets.TechRegexes {
		if entry.Name != "iis" {
			continue
		}
		if len(entry.Aliases) != 1 ||
			entry.Aliases[0].To != "internet-information-server" {
			t.Fatalf("iis aliases: %+v", entry.Aliases)
		}
	}
}
