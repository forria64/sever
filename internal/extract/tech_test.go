package extract

import (
	"io"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/forria64/sever/internal/signatures"
)

func writeSignaturesDir(t *testing.T, toml string) string {
	t.Helper()
	dir := t.TempDir()
	baseDir := filepath.Join(dir, "base")
	if err := os.MkdirAll(baseDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(baseDir, "tech-regex.toml"), []byte(toml), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

func setsForTechTest(t *testing.T) *signatures.Sets {
	t.Helper()
	dir := writeSignaturesDir(t, `
schema_version = 1

[[tech_regex]]
name = "autobahn-python"
source = "body"
mode = "all"
pattern = [{ regex = '<h1>autobahnpython([ 0-9.]+)</h1>', gate = "<h1>autobahnpython" }]

[[tech_regex]]
name = "caobox-cms"
source = "body"
mode = "any"
pattern = [{ regex = 'caobox|caobox\s+(v[0-9.]+)|<title>caobox cms', gate = "<title>caobox cms" }]

[[tech_regex]]
name = "samplecms"
source = "body"
mode = "any"
product = "sample_cms"
pattern = [{ regex = 'x-sample: (\d+\.\d+\.\d+)', gate = "x-sample:" }]

[[tech_regex]]
name = "apache"
source = "header"
mode = "all"
pattern = [{ regex = "apache+", gate = "server:" }]
`)
	sets, err := signatures.Load(filepath.Join(dir, "base"), dir, io.Discard)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	return sets
}

func TestDetectTechEmitsVersions(t *testing.T) {
	sets := setsForTechTest(t)

	body := []byte(`<html><h1>autobahnpython 1.2.3</h1></html>`)
	hits := DetectTech(body, nil, nil, nil, sets, 40)
	label := findHit(hits, "autobahn-python")
	if label == nil {
		t.Fatalf("autobahn label missing: %+v", hits)
	}
	if label.Version != "1.2.3" || label.Product != "autobahn-python" {
		t.Fatalf("wrong version decomposition: %+v", label)
	}

	// Alternation order decides which branch's capture surfaces: the
	// title branch sits leftmost and leaves group 1 empty, so the
	// version arrives only where no earlier branch matches first. The
	// corpus entry gates on the bare title branch.
	body = []byte(`<html>caobox v2.1<title>caobox cms</title></html>`)
	hits = DetectTech(body, nil, nil, nil, sets, 40)
	label = findHit(hits, "caobox-cms")
	if label == nil {
		t.Fatalf("caobox label missing: %+v", hits)
	}
	if label.Version != "" {
		t.Fatalf("leftmost title branch leaves group 1 empty: %+v", label)
	}
	body = []byte(`<html><title>caobox cms</title> plain page</html>`)
	hits = DetectTech(body, nil, nil, nil, sets, 40)
	label = findHit(hits, "caobox-cms")
	if label == nil || label.Version != "" {
		t.Fatalf("bare-branch match must keep the version empty: %+v", label)
	}

	// Inline product wins over the normalizer. The body is lowercased
	// before matching, so the pattern's gate carries the lowercase
	// shape and the capture still yields the full version.
	body = []byte(`x-sample: 4.2.7`)
	hits = DetectTech(body, nil, nil, nil, sets, 40)
	label = findHit(hits, "samplecms")
	if label == nil || label.Product != "sample_cms" || label.Version != "4.2.7" {
		t.Fatalf("inline product decomposition: %+v", label)
	}
}

func TestDetectTechHeaderSource(t *testing.T) {
	sets := setsForTechTest(t)
	hits := DetectTech(nil, []string{"Server: Apache"}, nil, nil, sets, 40)
	if label := findHit(hits, "apache"); label == nil {
		t.Fatalf("header label missing: %+v", hits)
	} else if label.Version != "" {
		t.Fatalf("versionless header entry captured %q", label.Version)
	}
}

// TestShippedNextJSFingerprintsProduceOneLabel pins the duplicate-label
// regression: __NEXT_DATA__, next.version, and X-Powered-By Next.js
// all describe one product and must land under one label carrying the
// header's version evidence.
func TestShippedNextJSFingerprintsProduceOneLabel(t *testing.T) {
	sets := loadTestSets(t)
	body := []byte(`<script>window.__NEXT_DATA__ = {}; next.version = "16.1.0"</script>`)
	headers := http.Header{"X-Powered-By": []string{"Next.js 16.1.0"}}
	hits := DetectTech(body, []string{"X-Powered-By: Next.js 16.1.0"}, nil, headers, sets, 50)
	labels := TechLabels(hits)
	count := 0
	for _, label := range labels {
		if label == "nextjs" {
			count++
		}
		if label == "next-js" {
			t.Fatalf("duplicate next-js label returned: %v", labels)
		}
	}
	if count != 1 {
		t.Fatalf("nextjs labels %d in %v, want exactly one", count, labels)
	}
	hit := findHit(hits, "nextjs")
	if hit == nil || hit.Product != "next" || hit.Version != "16.1.0" {
		t.Fatalf("nextjs version evidence wrong: %+v", hits)
	}
}

// TestShippedNextJSVersionlessHeaderFires pins the default Next.js
// header shape: X-Powered-By: Next.js carries no version, and the
// product must still be detected from the header alone.
func TestShippedNextJSVersionlessHeaderFires(t *testing.T) {
	sets := loadTestSets(t)
	headers := http.Header{"X-Powered-By": []string{"Next.js"}}
	hits := DetectTech(nil, []string{"X-Powered-By: Next.js"}, nil, headers, sets, 50)
	hit := findHit(hits, "nextjs")
	if hit == nil {
		t.Fatalf("versionless Next.js header produced no nextjs hit: %+v", hits)
	}
	if hit.Version != "" {
		t.Fatalf("versionless header produced version %q", hit.Version)
	}
}

// TestDetectTechCookieAndHeaderFingerprints pins the structured-value
// lanes: cookie names fire exact compound fingerprints (never values),
// header fingerprints match by canonical name with an optional value
// regex whose group one is the version, and an empty pattern is
// presence-only.
func TestDetectTechCookieAndHeaderFingerprints(t *testing.T) {
	dir := t.TempDir()
	baseDir := filepath.Join(dir, "base")
	if err := os.MkdirAll(baseDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(baseDir, "cookie-fingerprints.toml"), []byte(`
schema_version = 1

[[cookie_fingerprint]]
name = "laravel"
pattern = 'laravel_session'

[[cookie_fingerprint]]
name = "php"
pattern = 'PHPSESSID'
`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(baseDir, "header-fingerprints.toml"), []byte(`
schema_version = 1

[[header_fingerprint]]
name = "x-aspnet-version"
pattern = '^([\d.]+)$'
product = "microsoft-asp.net"

[[header_fingerprint]]
name = "x-vercel-id"
product = "vercel"
`), 0o644); err != nil {
		t.Fatal(err)
	}
	sets, err := signatures.Load(filepath.Join(dir, "base"), dir, io.Discard)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	hits := DetectTech(nil, nil,
		[]string{"laravel_session", "PHPSESSID", "unrelated"},
		nil, sets, 40)
	labels := map[string]int{}
	for _, hit := range hits {
		labels[hit.Label]++
	}
	if labels["laravel"] != 1 || labels["php"] != 1 {
		t.Fatalf("cookie hits wrong: %+v", hits)
	}

	hits = DetectTech(nil, nil, nil, nil, sets, 40)
	if len(hits) != 0 {
		t.Fatalf("no evidence produced hits: %+v", hits)
	}
}

func TestDetectTechHeaderFingerprintValues(t *testing.T) {
	dir := t.TempDir()
	baseDir := filepath.Join(dir, "base")
	if err := os.MkdirAll(baseDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(baseDir, "header-fingerprints.toml"), []byte(`
schema_version = 1

[[header_fingerprint]]
name = "x-aspnet-version"
pattern = '^([\d.]+)$'
product = "microsoft-asp.net"

[[header_fingerprint]]
name = "x-vercel-id"
product = "vercel"

[[header_fingerprint]]
name = "server-wrong-value"
pattern = '^nginx$'
product = "nginx"
`), 0o644); err != nil {
		t.Fatal(err)
	}
	sets, err := signatures.Load(filepath.Join(dir, "base"), dir, io.Discard)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	headers := http.Header{}
	headers.Set("X-AspNet-Version", "4.0.30319")
	headers.Set("X-Vercel-Id", "fra1::abc")
	headers.Set("Server", "Apache")
	hits := DetectTech(nil, nil, nil, headers, sets, 40)

	found := map[string]string{}
	for _, hit := range hits {
		found[hit.Label] = hit.Version
	}
	if found["microsoft-asp.net"] != "4.0.30319" {
		t.Fatalf("version not extracted from value: %+v", hits)
	}
	if _, ok := found["vercel"]; !ok {
		t.Fatalf("presence-only fingerprint missed: %+v", hits)
	}
	if _, ok := found["nginx"]; ok {
		t.Fatalf("value pattern fired on wrong value: %+v", hits)
	}
}

func TestDetectTechModeAllCountsBareMatches(t *testing.T) {
	sets := setsForTechTest(t)
	// autobahn-python is ModeAll with one pattern: a match without a
	// usable version (only spaces captured) still satisfies the mode.
	body := []byte(`<html><h1>autobahnpython  </h1></html>`)
	hits := DetectTech(body, nil, nil, nil, sets, 40)
	if label := findHit(hits, "autobahn-python"); label == nil {
		t.Fatalf("ModeAll bare match must still label: %+v", hits)
	}
}

// TestDetectTechHeaderRegexStaysOnItsHeaderLine pins the per-line header
// regex contract: an unrelated random header value cannot satisfy a
// fingerprint gated on another header.
func TestDetectTechHeaderRegexStaysOnItsHeaderLine(t *testing.T) {
	sets := loadTestSets(t)
	headers := []string{
		"X-Amz-Cf-Id: synthetic-request-jsp-value",
		"X-Powered-By: Next.js",
	}
	hits := DetectTech(nil, headers, nil, nil, sets, 50)
	if findHit(hits, "javaserver-pages") != nil {
		t.Fatalf("unrelated header value fired javaserver-pages: %+v", hits)
	}
	hits = DetectTech(nil, []string{"X-Powered-By: JSP/2.3"}, nil, nil, sets, 50)
	hit := findHit(hits, "javaserver-pages")
	if hit == nil || hit.Version != "2.3" {
		t.Fatalf("real JSP header fingerprint wrong: %+v", hits)
	}
}

// TestShippedCloudflareDetectionAvoidsBareWord pins the Cloudflare
// precision contract: prose mentioning the vendor must not label the
// page, while the safe window render and header fingerprints still do.
func TestShippedCloudflareDetectionAvoidsBareWord(t *testing.T) {
	sets := loadTestSets(t)
	prose := DetectTech(
		[]byte(`<html><body>Privacy notice: we use Cloudflare for protection.</body></html>`),
		nil, nil, nil, sets, 50)
	if findHit(prose, "cloudflare") != nil {
		t.Fatalf("bare Cloudflare prose fired the label: %+v", prose)
	}
	script := DetectTech(
		[]byte(`<script>window.CloudFlare = {};</script>`),
		nil, nil, nil, sets, 50)
	if findHit(script, "cloudflare") == nil {
		t.Fatalf("window.cloudflare literal missed: %+v", script)
	}
	cfRayHeaders := http.Header{"Cf-Ray": []string{"8a1b2c3d4e5f"}}
	if hits := DetectTech(nil, []string{"Cf-Ray: 8a1b2c3d4e5f"}, nil,
		cfRayHeaders, sets, 50); findHit(hits, "cloudflare") == nil {
		t.Fatalf("cf-ray header fingerprint missed: %+v", hits)
	}
	serverHeaders := http.Header{"Server": []string{"cloudflare"}}
	if hits := DetectTech(nil, []string{"Server: cloudflare"}, nil,
		serverHeaders, sets, 50); findHit(hits, "cloudflare") == nil {
		t.Fatalf("server cloudflare fingerprint missed: %+v", hits)
	}
}

// TestShippedHeaderFingerprintUsesMappedHeader pins the separate
// header field: synthesized keys such as server-jetty read the Server
// header instead of looking up a header literally named server-jetty.
func TestShippedHeaderFingerprintUsesMappedHeader(t *testing.T) {
	shipped := loadTestSets(t)
	sets := &signatures.Sets{
		HeaderFingerprints: shipped.HeaderFingerprints,
	}
	headers := http.Header{"Server": []string{"Jetty(9.4.44)"}}
	hits := DetectTech(nil, nil, nil, headers, sets, 50)
	hit := findHit(hits, "jetty")
	if hit == nil || hit.Version != "9.4.44" {
		t.Fatalf("mapped Server fingerprint missed: %+v", hits)
	}
}

func findHit(hits []TechHit, label string) *TechHit {
	for i := range hits {
		if hits[i].Label == label {
			return &hits[i]
		}
	}
	return nil
}
