package signatures

import (
	"strings"
	"testing"
)

func TestShippedEvidenceTablesLoad(t *testing.T) {
	dir := writeBaseFiles(t, t.TempDir())
	sets, err := loadFrom(t, dir)
	if err != nil {
		t.Fatalf("Load shipped defaults: %v", err)
	}
	if len(sets.APISpecPaths) == 0 || len(sets.EnumPaths) == 0 || len(sets.HostTags) == 0 ||
		len(sets.EndpointPatterns) == 0 || len(sets.DenialShapes) == 0 ||
		len(sets.AuthHeaderHints) == 0 || len(sets.RouteParsers) == 0 ||
		len(sets.Bundlers) == 0 || len(sets.DedupParams) == 0 ||
		len(sets.CookieFingerprints) == 0 || len(sets.HeaderFingerprints) == 0 ||
		len(sets.MailFingerprints) == 0 || len(sets.SinkPatterns) == 0 {
		t.Fatalf("evidence tables empty: specs=%d enum=%d tags=%d endpoints=%d denial=%d auth=%d "+
			"routes=%d bundlers=%d dedup=%d cookies=%d headers=%d mail=%d sinks=%d",
			len(sets.APISpecPaths), len(sets.EnumPaths), len(sets.HostTags), len(sets.EndpointPatterns),
			len(sets.DenialShapes), len(sets.AuthHeaderHints), len(sets.RouteParsers),
			len(sets.Bundlers), len(sets.DedupParams), len(sets.CookieFingerprints),
			len(sets.HeaderFingerprints), len(sets.MailFingerprints), len(sets.SinkPatterns))
	}
	routePriorities := make([]int, 0, len(sets.RouteParsers))
	for _, parser := range sets.RouteParsers {
		routePriorities = append(routePriorities, parser.Priority)
	}
	for i := 1; i < len(routePriorities); i++ {
		if routePriorities[i-1] > routePriorities[i] {
			t.Fatalf("route parsers not priority-sorted: %v", routePriorities)
		}
	}
	for _, path := range sets.APISpecPaths {
		if !strings.HasPrefix(path.Path, "/") || strings.Contains(path.Path, "://") {
			t.Fatalf("bad spec path %+v", path)
		}
	}
	for _, path := range sets.EnumPaths {
		if !strings.HasPrefix(path.Path, "/") || strings.Contains(path.Path, "://") ||
			strings.Contains(path.Path, "..") {
			t.Fatalf("bad enum path %+v", path)
		}
	}
	publicSecrets := 0
	for _, secret := range sets.Secrets {
		if secret.Confidence == ConfidencePublic {
			publicSecrets++
		}
	}
	if publicSecrets == 0 {
		t.Fatal("no public-confidence secret entries loaded")
	}
}

func TestDenialShapeRequiresFingerprint(t *testing.T) {
	dir := writeDir(t, map[string]string{
		"base/denial-markers.toml": `
schema_version = 1

[[denial_shape]]
name = "status-only"
status_codes = [403]
`,
	})
	if _, err := loadFrom(t, dir); err == nil {
		t.Fatal("status-only denial shape must fail validation")
	}
}

func TestAPISpecPathValidation(t *testing.T) {
	dir := writeDir(t, map[string]string{
		"base/api-spec-paths.toml": `
schema_version = 1

[[api_spec_path]]
name = "bad"
path = "https://example.com/openapi.json"
kind = "openapi"
`,
	})
	if _, err := loadFrom(t, dir); err == nil {
		t.Fatal("absolute URL spec path must fail validation")
	}
}

func TestEnumPathValidation(t *testing.T) {
	cases := map[string]string{
		"absolute url": "https://example.com/admin",
		"relative":     "admin",
		"root":         "/",
		"traversal":    "/admin/../secret",
		"query":        "/admin?x=1",
		"fragment":     "/admin#frag",
		"whitespace":   "/admin panel",
	}
	for name, path := range cases {
		dir := writeDir(t, map[string]string{
			"base/enum-paths.toml": `
schema_version = 1

[[enum_path]]
name = "bad"
path = "` + path + `"
`,
		})
		if _, err := loadFrom(t, dir); err == nil {
			t.Fatalf("%s: bad enum path %q must fail validation", name, path)
		}
	}
	dir := writeDir(t, map[string]string{"base/enum-paths.toml": `
schema_version = 1

[[enum_path]]
name = "  "
path = "/admin"
`})
	if _, err := loadFrom(t, dir); err == nil {
		t.Fatal("blank enum_path name must fail validation")
	}
	dir = writeDir(t, map[string]string{"base/enum-paths.toml": `
schema_version = 1

[[enum_path]]
name = "admin-a"
path = "/admin"

[[enum_path]]
name = "admin-b"
path = "/admin"
`})
	if _, err := loadFrom(t, dir); err == nil {
		t.Fatal("duplicate enum_path path must fail validation")
	}
	validDir := writeDir(t, map[string]string{"base/enum-paths.toml": `
schema_version = 1

[[enum_path]]
name = "admin"
path = "/admin"
`})
	validSets, err := loadFrom(t, validDir)
	if err != nil {
		t.Fatalf("valid enum path rejected: %v", err)
	}
	if len(validSets.EnumPaths) != 1 || validSets.EnumPaths[0].Name != "admin" ||
		validSets.EnumPaths[0].Path != "/admin" {
		t.Fatalf("valid enum paths = %+v", validSets.EnumPaths)
	}
}

func TestRouteParserValidation(t *testing.T) {
	dir := writeDir(t, map[string]string{
		"base/route-parsers.toml": `
schema_version = 1

[[route_parser]]
name = "bad-style"
pattern = "x"
param_style = "regex"
`,
	})
	if _, err := loadFrom(t, dir); err == nil {
		t.Fatal("unknown param_style must fail validation")
	}
	dir = writeDir(t, map[string]string{
		"base/route-parsers.toml": `
schema_version = 1

[[route_parser]]
name = "no-capture"
pattern = "path:[0-9]+"
param_style = "colon"
`,
	})
	if _, err := loadFrom(t, dir); err == nil {
		t.Fatal("pattern without capture group one must fail validation")
	}
}

func TestBundlerAndDedupParamValidation(t *testing.T) {
	dir := writeDir(t, map[string]string{
		"base/bundler-fingerprints.toml": `
schema_version = 1

[[bundler]]
name = "bad-regex"
pattern = "([unclosed"
`,
	})
	if _, err := loadFrom(t, dir); err == nil {
		t.Fatal("uncompilable bundler pattern must fail validation")
	}
	dir = writeDir(t, map[string]string{
		"base/dedup-params.toml": `
schema_version = 1

[[dedup_param]]
name = "  "
`,
	})
	if _, err := loadFrom(t, dir); err == nil {
		t.Fatal("blank dedup_param name must fail validation")
	}
}

func TestSinkPatternValidation(t *testing.T) {
	cases := map[string]string{
		"unknown kind": `
schema_version = 1

[[sink_pattern]]
name = "bad-kind"
kind = "regex"
property = "innerHTML"
`,
		"property kind without property": `
schema_version = 1

[[sink_pattern]]
name = "no-property"
kind = "property-assignment"
receiver_object = "document"
`,
		"property kind with global": `
schema_version = 1

[[sink_pattern]]
name = "both"
kind = "method-call"
property = "write"
global = "eval"
`,
		"global kind without global": `
schema_version = 1

[[sink_pattern]]
name = "no-global"
kind = "global-call"
`,
		"global kind with property": `
schema_version = 1

[[sink_pattern]]
name = "mixed"
kind = "constructor"
global = "Function"
property = "innerHTML"
`,
		"global kind with receiver object": `
schema_version = 1

[[sink_pattern]]
name = "narrowed-global"
kind = "global-call"
global = "eval"
receiver_object = "document"
`,
		"unknown first_arg": `
schema_version = 1

[[sink_pattern]]
name = "bad-first-arg"
kind = "global-call"
global = "setTimeout"
first_arg = "number"
`,
		"property kind with first_arg": `
schema_version = 1

[[sink_pattern]]
name = "property-first-arg"
kind = "property-assignment"
property = "innerHTML"
first_arg = "string"
`,
		"constructor with first_arg": `
schema_version = 1

[[sink_pattern]]
name = "constructor-first-arg"
kind = "constructor"
global = "Function"
first_arg = "string"
`,
	}
	for name, toml := range cases {
		dir := writeDir(t, map[string]string{"base/sink-patterns.toml": toml})
		if _, err := loadFrom(t, dir); err == nil {
			t.Fatalf("%s must fail validation", name)
		}
	}
}

func TestShippedCatLoads(t *testing.T) {
	dir := writeBaseFiles(t, t.TempDir())
	sets, err := loadFrom(t, dir)
	if err != nil {
		t.Fatalf("Load shipped defaults: %v", err)
	}
	if len(sets.Cats) == 0 {
		t.Fatal("no cat patterns loaded")
	}
	for _, cat := range sets.Cats {
		if cat.Name == "" || cat.Pattern == nil {
			t.Fatalf("bad cat entry: %+v", cat)
		}
	}
}

func TestCatValidation(t *testing.T) {
	dir := writeDir(t, map[string]string{
		"base/cats.toml": `
schema_version = 1

[[cat]]
name = "bad-cat"
pattern = "([unclosed"
`,
	})
	if _, err := loadFrom(t, dir); err == nil {
		t.Fatal("uncompilable cat pattern must fail validation")
	}
}
