package surface

import (
	"regexp"
	"strings"
	"testing"

	"github.com/forria64/sever/internal/signatures"
)

func TestNormalizeProductName(t *testing.T) {
	cases := map[string]string{
		"Next.js":     "next.js",
		"Sample CMS":  "sample-cms",
		"  Apache 2 ": "apache-2",
	}
	for name, want := range cases {
		if got := NormalizeProductName(name); got != want {
			t.Fatalf("NormalizeProductName(%q) = %q, want %q", name, got, want)
		}
	}
}

func TestNormalizeVersion(t *testing.T) {
	cases := map[string]string{
		"1.2.3":        "1.2.3",
		"v1.2.3":       "1.2.3",
		"V2.0":         "2.0",
		" 1.0.4":       "1.0.4",
		"3.6.0.":       "3.6.0",
		"1.2.3-beta":   "1.2.3",
		"6.4.2.1.":     "6.4.2.1",
		"express":      "",
		"":             "",
		"nginx/1.24.0": "",
	}
	for value, want := range cases {
		if got := NormalizeVersion(value); got != want {
			t.Fatalf("NormalizeVersion(%q) = %q, want %q", value, got, want)
		}
	}
}

func TestVersionShape(t *testing.T) {
	cases := map[string]string{
		"1.2.3":   "full",
		"1.2":     "partial",
		"7":       "bare",
		"":        "",
		"1.2.3.4": "full",
		"1..2":    "",
	}
	for version, want := range cases {
		if got := VersionShape(version); got != want {
			t.Fatalf("VersionShape(%q) = %q, want %q", version, got, want)
		}
	}
}

func TestDecomposeTechLabel(t *testing.T) {
	record, ok := DecomposeTechLabel("sample-cms", "sample", " 1.2.3")
	if !ok || record.Product != "sample" || record.Version != "1.2.3" {
		t.Fatalf("inline product: %+v ok=%v", record, ok)
	}
	record, ok = DecomposeTechLabel("Sample CMS", "", "v2.10")
	if !ok || record.Product != "sample-cms" || record.Version != "2.10" {
		t.Fatalf("normalizer fallback: %+v ok=%v", record, ok)
	}
	if _, ok := DecomposeTechLabel("sample-cms", "", "beta"); ok {
		t.Fatal("versionless capture must not decompose")
	}
}

func TestDecomposeCustomField(t *testing.T) {
	aliases := aliasesFromPairs([]signatures.AliasRef{
		{From: "Express", To: "express"},
		{From: "PHP", To: "php"},
	})

	record, ok := DecomposeCustomField("php_version", "", "8.2.1", aliases)
	if !ok || record.Product != "php" || record.Version != "8.2.1" {
		t.Fatalf("suffix rule: %+v ok=%v", record, ok)
	}
	record, ok = DecomposeCustomField("aspnet_version", "asp.net", "4.8", aliases)
	if !ok || record.Product != "asp.net" || record.Version != "4.8" {
		t.Fatalf("inline product wins: %+v ok=%v", record, ok)
	}
	if _, ok := DecomposeCustomField("powered_by_value", "", "Express/4.18.2", aliases); !ok {
		t.Fatal("free-text alias resolution must produce a row")
	}
	record, ok = DecomposeCustomField("powered_by_value", "", "PHP/8.2.1", aliases)
	if !ok || record.Product != "php" || record.Version != "8.2.1" {
		t.Fatalf("free-text PHP resolution: %+v ok=%v", record, ok)
	}
	if _, ok := DecomposeCustomField("powered_by_value", "", "Mystery/1.0", aliases); ok {
		t.Fatal("unknown free-text token must stay informational")
	}
	if _, ok := DecomposeCustomField("powered_by_value", "", "Express", aliases); ok {
		t.Fatal("free text without a version must stay informational")
	}
	if _, ok := DecomposeCustomField("build_id", "", "a1b2c3", aliases); ok {
		t.Fatal("selector names must stay informational")
	}
	if _, ok := DecomposeCustomField("shopify_theme", "", "Sense", aliases); ok {
		t.Fatal("theme names must stay informational")
	}
	if _, ok := DecomposeCustomField("wpver", "", "6.4.2", aliases); ok {
		t.Fatal("non version-shaped names must stay informational")
	}
}

// aliasesFromPairs builds the free-text lookup map the crawl hands to
// DecomposeCustomField, the way freeTextAliases flattens the folded
// field lists.
func aliasesFromPairs(refs []signatures.AliasRef) map[string]string {
	aliases := make(map[string]string, len(refs))
	for _, ref := range refs {
		aliases[strings.ToLower(ref.From)] = ref.To
	}
	return aliases
}

func TestFreeTextAliasesFlattensSelectorLists(t *testing.T) {
	sets := &signatures.Sets{CustomFields: []signatures.CustomField{
		{Name: "powered_by_value", Aliases: []signatures.AliasRef{
			{From: "Express", To: "express"},
			{From: "Ruby on Rails", To: "rails"},
		}},
		{Name: "server_value", Aliases: []signatures.AliasRef{
			{From: "express", To: "express"},
		}},
	}}
	aliases := freeTextAliases(sets)
	if aliases["express"] != "express" || aliases["ruby on rails"] != "rails" {
		t.Fatalf("free-text alias map: %v", aliases)
	}
}

func wordpressLiterals() []signatures.TechLiteral {
	return []signatures.TechLiteral{
		{Name: "wordpress", Source: signatures.SourceBody, Mode: signatures.ModeAny,
			Literals: []string{"wp-content", "wp-includes"},
			Product:  "wordpress", Paths: []string{"wp-content", "wp-includes"}},
	}
}

func TestProductForURLPath(t *testing.T) {
	sets := &signatures.Sets{TechLiterals: wordpressLiterals()}
	if got := ProductForURLPath("/wp-includes/js/wp-emoji-release.min.js?ver=6.4.2", sets); got != "wordpress" {
		t.Fatalf("url pattern resolution: %q", got)
	}
	if got := ProductForURLPath("/assets/app.js?ver=6.4.2", sets); got != "" {
		t.Fatalf("unmatched path resolved to %q", got)
	}
}

func TestExtractAssetVersionsGeneric(t *testing.T) {
	sets := &signatures.Sets{
		TechLiterals: append(wordpressLiterals(), signatures.TechLiteral{
			Name: "jquery", Source: signatures.SourceBody, Mode: signatures.ModeAny, Literals: []string{"jquery"},
		}),
	}
	body := []byte(
		`<script src="/js/jquery-3.6.0.min.js"></script>` +
			`<link href="/wp-includes/js/wp-emoji-release.min.js?ver=6.4.2">` +
			`<img src="/theme/banner-2024.png">`)
	hits := ExtractAssetVersions(body, sets, 100)
	got := map[string]string{}
	for _, hit := range hits {
		got[hit.Product] = hit.Version
	}
	if got["jquery"] != "3.6.0" {
		t.Fatalf("jquery version claim missing: %v", hits)
	}
	if got["wordpress"] != "6.4.2" {
		t.Fatalf("wordpress ver= claim missing: %v", hits)
	}
	if _, present := got["banner"]; present {
		t.Fatalf("invented prefix produced a row: %v", hits)
	}
}

func TestExtractAssetVersionsBareVerIsLead(t *testing.T) {
	sets := &signatures.Sets{}
	hits := ExtractAssetVersions([]byte(`/assets/app.css?ver=2.0`), sets, 100)
	if len(hits) != 0 {
		t.Fatalf("bare ?ver= must stay a display lead: %v", hits)
	}
}

func TestExtractAssetVersionsVerClaimNeedsDottedShape(t *testing.T) {
	sets := &signatures.Sets{
		TechLiterals: wordpressLiterals(),
	}
	// Epoch-timestamp cache busters and bare counters are not versions.
	body := []byte(
		`<script src="/wp-content/plugins/x/app.js?ver=1748360411"></script>` +
			`<script src="/wp-includes/js/x.js?ver=3"></script>`)
	hits := ExtractAssetVersions(body, sets, 100)
	if len(hits) != 0 {
		t.Fatalf("undotted ver= claims must not produce rows: %v", hits)
	}
}

func TestExtractAssetVersionsNameClaimNeedsDottedShape(t *testing.T) {
	sets := &signatures.Sets{
		TechLiterals: []signatures.TechLiteral{
			{Name: "signal", Source: signatures.SourceBody, Mode: signatures.ModeAny, Literals: []string{"signaldata"}},
		},
	}
	// A bare year beside a name (signal-2024) is a date or a tag, not a
	// version; the name path holds the same dotted line as the ver= path.
	body := []byte(`<script src="/wp-content/plugins/signal/lib/signal-2024/signal.min.js"></script>`)
	hits := ExtractAssetVersions(body, sets, 100)
	if len(hits) != 0 {
		t.Fatalf("undotted name claim must not produce rows: %v", hits)
	}
}

// TestExtractAssetVersionsCuratedClaimSuppressesGenericVer pins the
// ver= path: a wp-content plugin asset whose curated pattern names the
// plugin must not also claim its version for wordpress through the
// literal path prefixes.
func TestExtractAssetVersionsCuratedClaimSuppressesGenericVer(t *testing.T) {
	sets := &signatures.Sets{
		AssetPatterns: []signatures.AssetPattern{
			{
				Name:    "contact-form-7",
				Product: "contact-form-7",
				Pattern: compileForTest(t, `/wp-content/plugins/contact-form-7/.+\.js(?:\?ver=([\d.]+))?`),
			},
		},
		TechLiterals: wordpressLiterals(),
	}
	body := []byte(`<script src="/wp-content/plugins/contact-form-7/includes/js/scripts.js?ver=6.1.3"></script>`)
	hits := ExtractAssetVersions(body, sets, 100)
	if len(hits) != 1 {
		t.Fatalf("generic claim must collapse to the curated row: %v", hits)
	}
	if hits[0].Product != "contact-form-7" || hits[0].Version != "6.1.3" {
		t.Fatalf("wrong curated row: %+v", hits[0])
	}
}

// TestExtractAssetVersionsCuratedClaimSuppressesNameAdjacent pins the
// name-adjacent path: a curated pattern claiming the whole asset URL
// also stops the display-name index there, so a claimed URL carries
// exactly the curated row and nothing else.
func TestExtractAssetVersionsCuratedClaimSuppressesNameAdjacent(t *testing.T) {
	sets := &signatures.Sets{
		AssetPatterns: []signatures.AssetPattern{
			{
				Name:    "contact-form-7",
				Product: "contact-form-7",
				Pattern: compileForTest(t, `/wp-content/plugins/contact-form-7/.+\.js`),
			},
		},
		TechLiterals: append(wordpressLiterals(),
			signatures.TechLiteral{
				Name: "jquery", Source: signatures.SourceBody, Mode: signatures.ModeAny, Literals: []string{"jquery"},
			},
		),
	}
	body := []byte(`<script src="/wp-content/plugins/contact-form-7/includes/js/jquery-3.6.0.min.js"></script>`)
	hits := ExtractAssetVersions(body, sets, 100)
	if len(hits) != 0 {
		t.Fatalf("curated-claimed URL must suppress the name-adjacent path: %v", hits)
	}
}

func TestProductForURLPathSkipsUnownedPluginThemePaths(t *testing.T) {
	sets := &signatures.Sets{
		TechLiterals: wordpressLiterals(),
	}
	if got := ProductForURLPath("/wp-content/plugins/contact-form-7/includes/js/index.js?ver=6.1.3", sets); got != "" {
		t.Fatalf("plugin path claimed %q; the slug owns the version", got)
	}
	if got := ProductForURLPath("/wp-content/themes/example-theme/css/theme.min.css?ver=1.0.3", sets); got != "" {
		t.Fatalf("theme path claimed %q; the theme owns the version", got)
	}
	if got := ProductForURLPath("/wp-includes/js/wp-emoji-release.min.js?ver=6.4.2", sets); got != "wordpress" {
		t.Fatalf("core asset must still resolve: %q", got)
	}
}

func TestExtractAssetVersionsPluginPathWithoutCuratedProducesNothing(t *testing.T) {
	sets := &signatures.Sets{
		TechLiterals: wordpressLiterals(),
	}
	body := []byte(`<script src="/wp-content/plugins/custom-users-order/css/customdisplay.css?ver=7.0.9"></script>`)
	hits := ExtractAssetVersions(body, sets, 100)
	if len(hits) != 0 {
		t.Fatalf("unowned plugin slug must not invent a product: %v", hits)
	}
}

func TestProductForURLPathKnownFileNamesOwnTheirVersion(t *testing.T) {
	sets := &signatures.Sets{
		TechLiterals: append(wordpressLiterals(),
			signatures.TechLiteral{
				Name: "jquery", Source: signatures.SourceBody, Mode: signatures.ModeAny, Literals: []string{"jquery"},
			},
			signatures.TechLiteral{
				Name: "underscore-js", Source: signatures.SourceBody, Mode: signatures.ModeAny, Literals: []string{"underscore"},
			},
		),
	}
	if got := ProductForURLPath("/wp-includes/js/jquery/jquery.min.js?ver=3.7.1", sets); got != "jquery" {
		t.Fatalf("vendored jquery must keep its own product: %q", got)
	}
	// underscore.min.js resolves through the shipped underscore-js asset
	// pattern (curated claim), not the file-name stem: the stem walk
	// stops before "underscore" (the entry name is underscore-js).
	if got := ProductForURLPath("/wp-includes/js/underscore.min.js?ver=1.13.8", sets); got != "" {
		t.Fatalf("unclaimed vendored underscore resolved %q", got)
	}
	if got := ProductForURLPath("/wp-includes/js/wp-util.min.js?ver=7.0.9", sets); got != "wordpress" {
		t.Fatalf("core-named asset must stay wordpress: %q", got)
	}
}

func TestProductForURLPathVendoredJsAssetsStayUnclaimed(t *testing.T) {
	sets := &signatures.Sets{
		TechLiterals: wordpressLiterals(),
	}
	// Unknown vendored libraries under /wp-includes/js/ (zxcvbn, clipboard)
	// do not claim their version for wordpress; core-named assets do.
	if got := ProductForURLPath("/wp-includes/js/zxcvbn-async.min.js?ver=1.0", sets); got != "" {
		t.Fatalf("vendored zxcvbn claimed %q", got)
	}
	if got := ProductForURLPath("/wp-includes/js/clipboard.min.js?ver=2.0.11", sets); got != "" {
		t.Fatalf("vendored clipboard claimed %q", got)
	}
	if got := ProductForURLPath("/wp-includes/css/dashicons.min.css?ver=7.0.9", sets); got != "wordpress" {
		t.Fatalf("core css must stay wordpress: %q", got)
	}
	if got := ProductForURLPath("/wp-includes/js/wp-emoji-release.min.js?ver=7.0.9", sets); got != "wordpress" {
		t.Fatalf("core emoji script must stay wordpress: %q", got)
	}
	// Uploads are operator content: a plugin data file's cache buster
	// (wpo-plugins-tables-list.json?ver=23) is not a core version.
	if got := ProductForURLPath("/wp-content/uploads/wpo/wpo-plugins-tables-list.json?ver=23", sets); got != "" {
		t.Fatalf("uploads path claimed %q", got)
	}
}

func TestExtractAssetVersionsCuratedBeatsGeneric(t *testing.T) {
	sets := &signatures.Sets{
		AssetPatterns: []signatures.AssetPattern{
			{Name: "aos-cdn", Product: "aos", Pattern: compileForTest(t, `unpkg\.com/aos@([\d.]+)/`)},
		},
		TechLiterals: []signatures.TechLiteral{
			{Name: "aos", Source: signatures.SourceBody, Mode: signatures.ModeAny, Literals: []string{"aos"}},
		},
	}
	body := []byte(`<script src="https://unpkg.com/aos@2.3.1/dist/aos.js"></script>`)
	hits := ExtractAssetVersions(body, sets, 100)
	if len(hits) != 1 {
		t.Fatalf("curated plus generic collapsed to %d hits: %v", len(hits), hits)
	}
	if hits[0].Product != "aos" || hits[0].Version != "2.3.1" {
		t.Fatalf("wrong curated row: %+v", hits[0])
	}
}

func TestExtractAssetVersionsMatchCap(t *testing.T) {
	sets := &signatures.Sets{
		TechLiterals: []signatures.TechLiteral{
			{Name: "jquery", Source: signatures.SourceBody, Mode: signatures.ModeAny, Literals: []string{"jquery"}},
		},
	}
	body := []byte("")
	for i := 0; i < 10; i++ {
		body = append(body, []byte(`<script src="/js/jquery-3.6.0.min.js"></script>`)...)
	}
	hits := ExtractAssetVersions(body, sets, 3)
	if len(hits) != 1 {
		t.Fatalf("dedupe collapsed %d hits to %d", 10, len(hits))
	}
}

func TestProductNameIndexFoldedPairsWin(t *testing.T) {
	sets := &signatures.Sets{
		TechLiterals: []signatures.TechLiteral{
			{Name: "adobe-coldfusion", Source: signatures.SourceBody, Mode: signatures.ModeAny,
				Literals: []string{"coldfusion"}, Aliases: []signatures.AliasRef{
					{From: "adobe-coldfusion", To: "coldfusion"},
				}},
			{Name: "d3", Source: signatures.SourceBody, Mode: signatures.ModeAny,
				Literals: []string{"d3.version"}, Aliases: []signatures.AliasRef{
					{From: "d3", To: "d3.js"},
				}},
		},
	}
	names := productNameIndex(sets)
	if names["adobe-coldfusion"] != "coldfusion" {
		t.Fatalf("adobe-coldfusion resolved to %q, want coldfusion", names["adobe-coldfusion"])
	}
	if names["d3"] != "d3.js" {
		t.Fatalf("pair target must win over the entry name: %q", names["d3"])
	}
}

func TestDecomposeFreeTextUnknownToken(t *testing.T) {
	if _, ok := decomposeFreeText("nginx/1.24.0 (Ubuntu)", map[string]string{}); ok {
		t.Fatal("alias-miss free text must stay informational")
	}
}

func compileForTest(t *testing.T, raw string) *regexp.Regexp {
	t.Helper()
	re, err := regexp.Compile(raw)
	if err != nil {
		t.Fatalf("compiling %q: %v", raw, err)
	}
	return re
}
