package surface

import (
	"regexp"
	"testing"

	"github.com/forria64/sever/internal/signatures"
)

func testEndpointPatterns() []signatures.EndpointPattern {
	return []signatures.EndpointPattern{
		{
			Name: "api-path",
			Pattern: regexp.MustCompile(
				`["'](/(?:api|v[0-9]|graphql|rest|service)/[a-zA-Z0-9_\-./]{2,120})["']`),
		},
		{
			Name: "absolute-url",
			Pattern: regexp.MustCompile(
				`["'](https?://[a-zA-Z0-9_.\-]+(?:\.[a-z]{2,})(?:/[a-zA-Z0-9_\-./]{0,120})?)["']`),
		},
	}
}

// noiseSets builds a signature set whose non-endpoint host map carries
// the shipped defaults the extraction tests exercise.
func noiseSets() *signatures.Sets {
	return &signatures.Sets{
		EndpointPatterns: testEndpointPatterns(),
		NonEndpointHosts: map[string]bool{
			"www.w3.org":                true,
			"example.com":               true,
			"www.example.com":           true,
			"react.dev":                 true,
			"fonts.googleapis.com":      true,
			"github.com":                true,
			"challenges.cloudflare.com": true,
			"www.youtube.com":           true,
			"youtube.com":               true,
			"i.ytimg.com":               true,
			"player.vimeo.com":          true,
			"cdn.plyr.io":               true,
			"go.aniview.com":            true,
			"imasdk.googleapis.com":     true,
			"apps.apple.com":            true,
			"staging-securetoken.sandbox.googleapis.com": true,
			"www-googleapis-test.sandbox.google.com":     true,
		},
	}
}

// TestExtractEndpointsSkipsXMLNamespaces pins the live-target case:
// SVG and XLink namespace URIs harvested from bundle literals are
// vocabulary identifiers, never endpoints.
func TestExtractEndpointsSkipsXMLNamespaces(t *testing.T) {
	body := []byte(`x="http://www.w3.org/2000/svg" xlink="http://www.w3.org/1999/xlink"` +
		` api="https://api.example.com/v1/users"`)
	hits := ExtractEndpoints(body, noiseSets(), 100, func(string) bool { return false })

	if len(hits) != 1 {
		t.Fatalf("hits = %+v, want only the API URL", hits)
	}
	if hits[0].Endpoint != "https://api.example.com/v1/users" {
		t.Fatalf("wrong endpoint kept: %+v", hits[0])
	}
}

// TestExtractEndpointsScopeFollowsEndpointHost pins that scope is
// decided by the endpoint's own host: a bundle's scope never
// propagates to the strings it contains.
func TestExtractEndpointsScopeFollowsEndpointHost(t *testing.T) {
	body := []byte(`a="https://offsite.example.net/v1/data"` +
		` b="https://target.example.com/api/pay"`)
	hits := ExtractEndpoints(body, noiseSets(), 100, func(endpoint string) bool {
		return InScope(endpoint, "example.com")
	})
	if len(hits) != 2 {
		t.Fatalf("hits = %+v, want two endpoints", hits)
	}
	if hits[0].InScope {
		t.Fatalf("off-apex endpoint flagged in scope: %+v", hits[0])
	}
	if !hits[1].InScope {
		t.Fatalf("on-apex endpoint flagged out of scope: %+v", hits[1])
	}
}

// TestExtractEndpointsSkipsLibraryDocHosts pins the live-target case:
// case: documentation and CDN URLs harvested from library code
// (react.dev error pages, fonts.googleapis.com, example.com
// placeholders) are references, never endpoint rows.
func TestExtractEndpointsSkipsLibraryDocHosts(t *testing.T) {
	body := []byte(`a="https://example.com/" b="https://react.dev/errors/130"` +
		` c="https://fonts.googleapis.com/css?family=x" d="https://github.com/zloirock/core-js"` +
		` e="https://challenges.cloudflare.com/turnstile/v0/api.js"` +
		` keep="https://api.example.org/contact-info"`)
	hits := ExtractEndpoints(body, noiseSets(), 100, func(string) bool { return false })
	if len(hits) != 1 {
		t.Fatalf("hits = %+v, want only the API endpoint", hits)
	}
	if hits[0].Endpoint != "https://api.example.org/contact-info" {
		t.Fatalf("wrong endpoint kept: %+v", hits[0])
	}
}

// TestExtractEndpointsKeepsUnlistedHosts pins that the exclusion is a
// list of known-noise hosts, not a deny-all on unfamiliar domains.
func TestExtractEndpointsKeepsUnlistedHosts(t *testing.T) {
	body := []byte(`a="https://some-vendor.example.org/api/v2/items"`)
	hits := ExtractEndpoints(body, noiseSets(), 100, func(string) bool { return true })
	if len(hits) != 1 {
		t.Fatalf("hits = %+v, want the vendor endpoint kept", hits)
	}
}

// TestExtractEndpointsSkipsProtocolRelativeURLs pins the live-target
// case: a quoted protocol-relative legal-footer link
// ("//host.example/info/page.jsp?q=1") matches the query-bearing-path
// pattern because its character class includes slashes, but a
// protocol-relative URL is a host reference, never a path-shaped
// endpoint on the bundle's own host.
func TestExtractEndpointsSkipsProtocolRelativeURLs(t *testing.T) {
	queryBearing := signatures.EndpointPattern{
		Name: "query-bearing-path",
		Pattern: regexp.MustCompile(
			`["'](/[a-zA-Z0-9_\-./]{2,120}\?[a-zA-Z0-9_\-]+=[^"'\s]{0,200})["']`),
	}
	sets := noiseSets()
	sets.EndpointPatterns = append(sets.EndpointPatterns, queryBearing)
	body := []byte(`legal="//www.ftc.example/info/popup.jsp?wrkr_no=120"` +
		` route="/api/v1/orders?limit=10"`)
	hits := ExtractEndpoints(body, sets, 100, func(string) bool { return true })

	if len(hits) != 1 || hits[0].Endpoint != "/api/v1/orders?limit=10" {
		t.Fatalf("hits = %+v, want only the real API path", hits)
	}
}

// TestExtractEndpointsSkipsVideoAndSandboxNoise pins the live-target
// additions: embedded-player CDNs and Firebase sandbox/test endpoints
// are library constants, while production Firebase auth endpoints stay
// visible - they carry the target's auth posture.
func TestExtractEndpointsSkipsVideoAndSandboxNoise(t *testing.T) {
	body := []byte(`a="https://www.youtube.com/iframe_api" b="https://i.ytimg.com/vi/x"` +
		` c="https://player.vimeo.com/api/player.js" d="https://cdn.plyr.io/3.5.6/plyr.svg"` +
		` e="https://go.aniview.com/api/adserver6/vast/" f="https://imasdk.googleapis.com/js/sdkloader/ima3.js"` +
		` g="https://apps.apple.com/us/app/x/id1" h="https://staging-securetoken.sandbox.googleapis.com/v1/token"` +
		` i="https://www-googleapis-test.sandbox.google.com/identitytoolkit/v3/relyingparty/"` +
		` keep="https://securetoken.googleapis.com/v1/token"`)
	hits := ExtractEndpoints(body, noiseSets(), 100, func(string) bool { return false })
	if len(hits) != 1 {
		t.Fatalf("hits = %+v, want only the production Firebase endpoint", hits)
	}
	if hits[0].Endpoint != "https://securetoken.googleapis.com/v1/token" {
		t.Fatalf("wrong endpoint kept: %+v", hits[0])
	}
}

// TestExtractEndpointsNilSetFiltersNothing pins the nil-safety rule: a
// caller without the signature set (or a nil map) sees no filtering,
// never a panic. A nil set carries no endpoint patterns, so extraction
// returns nothing; a populated pattern set with a nil noise map keeps
// every endpoint.
func TestExtractEndpointsNilSetFiltersNothing(t *testing.T) {
	body := []byte(`a="http://www.w3.org/2000/svg" b="https://api.example.com/v1/x"`)
	if hits := ExtractEndpoints(body, nil, 100, func(string) bool { return false }); hits != nil {
		t.Fatalf("nil sets: hits = %+v, want nil", hits)
	}
	for _, sets := range []*signatures.Sets{
		{EndpointPatterns: testEndpointPatterns()},
		{EndpointPatterns: testEndpointPatterns(), NonEndpointHosts: map[string]bool{}},
	} {
		hits := ExtractEndpoints(body, sets, 100, func(string) bool { return false })
		if len(hits) != 2 {
			t.Fatalf("hits = %+v, want both kept", hits)
		}
	}
}
