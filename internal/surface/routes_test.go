package surface

import "testing"

// TestExtractRoutesRejectsNonPathLiterals pins the live-target case:
// SVG path data from icons and minified code fragments matched by the
// framework heuristics must never become routes.
func TestExtractRoutesRejectsNonPathLiterals(t *testing.T) {
	body := []byte(`path:"M10.083 4.248a2.322 2.322 0 0 0-.392-.787"` +
		` path:"/shop/:category"` +
		` path:"` + longCodeFragment() + `"`)
	hits := ExtractRoutes(body, 100)

	if len(hits) != 1 {
		t.Fatalf("hits = %+v, want the one path-shaped route", hits)
	}
	if hits[0].Route != "/shop/:category" {
		t.Fatalf("non-path route accepted: %+v", hits[0])
	}
}

// TestExtractRoutesNextManifest pins the JSON manifest branch: a Next.js
// build manifest is pure JSON (no bundler fingerprint), and its
// route-shaped keys become next-manifest routes, sorted under the cap.
func TestExtractRoutesNextManifest(t *testing.T) {
	body := []byte(`{"/":"/","/pricing":{"render":"static"},"/blog/[slug]":{},"/":{}}`)
	hits := ExtractRoutes(body, 10)
	if len(hits) != 3 {
		t.Fatalf("hits = %+v, want the three distinct route keys", hits)
	}
	if hits[0].Route != "/" || hits[0].Framework != "next-manifest" {
		t.Fatalf("first route wrong: %+v", hits[0])
	}
	if hits[1].Route != "/blog/[slug]" || hits[2].Route != "/pricing" {
		t.Fatalf("routes not sorted: %+v", hits)
	}
}

// TestExtractRoutesNextManifestIgnoresNonJSON keeps the branch cheap:
// a minified JS bundle body is a no-op, not a crash or a route.
func TestExtractRoutesNextManifestIgnoresNonJSON(t *testing.T) {
	body := []byte(`(self.webpackChunk="x",{"/not-a-route":1})`)
	if hits := ExtractRoutes(body, 10); len(hits) != 0 {
		t.Fatalf("non-JSON body produced routes: %+v", hits)
	}
}

func longCodeFragment() string {
	fragment := "/t);return new Qi(e)"
	for i := 0; i < 40; i++ {
		fragment += ".path.toString(),ji.isDocumentKey"
	}
	return fragment
}
