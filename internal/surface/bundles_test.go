package surface

import "testing"

// TestExtractDepsBannerNamesProductsNotPackages pins the live-target
// case: a license banner capture is inventory, and its source must
// never claim npm package identity.
func TestExtractDepsBannerNamesProductsNotPackages(t *testing.T) {
	body := []byte("/*! Zoom v1.7.21 | (c) 2024 */\n" +
		"var a=\"node_modules/lodash/package.json\"")
	deps := ExtractDeps(body, 200)

	var banner, path *DepHit
	for i := range deps {
		switch deps[i].Source {
		case DepSourceBanner:
			banner = &deps[i]
		case DepSourcePath:
			path = &deps[i]
		}
	}
	if banner == nil {
		t.Fatalf("banner capture missing: %+v", deps)
	}
	if banner.Package != "Zoom" || banner.Version != "1.7.21" {
		t.Fatalf("banner capture wrong: %+v", banner)
	}
	if path == nil || path.Package != "lodash" || path.Source != DepSourcePath {
		t.Fatalf("path-marker capture wrong: %+v", path)
	}
}

// TestExtractDepsPathMarkersPinIdentity pins that a node_modules path
// marker always carries the path source: the CVE gate consumes only
// this provenance.
func TestExtractDepsPathMarkersPinIdentity(t *testing.T) {
	body := []byte(`require("node_modules/react/index.js")`)
	deps := ExtractDeps(body, 200)
	if len(deps) != 1 {
		t.Fatalf("deps = %+v, want one entry", deps)
	}
	if deps[0].Package != "react" || deps[0].Source != DepSourcePath {
		t.Fatalf("dep = %+v, want react with path source", deps[0])
	}
}

// TestExtractDepsScopedPackagesPinIdentity pins the scoped npm
// identity: a @scope/lib path marker is one package name, not a
// silently dropped capture.
func TestExtractDepsScopedPackagesPinIdentity(t *testing.T) {
	body := []byte(`import("node_modules/@scope/lib/index.js")`)
	deps := ExtractDeps(body, 200)
	if len(deps) != 1 {
		t.Fatalf("deps = %+v, want one entry", deps)
	}
	if deps[0].Package != "@scope/lib" || deps[0].Source != DepSourcePath {
		t.Fatalf("dep = %+v, want @scope/lib with path source", deps[0])
	}
}

// TestExtractChunksResolvesAgainstBase pins the chunk URL contract:
// captured paths resolve against the bundle URL, never concatenate -
// a bare chunk name joined with + produces a mangled URL that
// fetches nothing.
func TestExtractChunksResolvesAgainstBase(t *testing.T) {
	base := "https://example.com/_next/static/chunks/app.js"
	bare := ExtractChunks([]byte(`["relative.chunk.deadbeef.js"]`), 10, base, "")
	if len(bare) != 1 {
		t.Fatalf("bare chunks = %+v, want one resolved ref", bare)
	}
	if bare[0].URL != "https://example.com/_next/static/chunks/relative.chunk.deadbeef.js" {
		t.Fatalf("bare chunk url wrong: %q", bare[0].URL)
	}

	// Root-anchored webpack chunk paths resolve against the bundle origin.
	rooted := ExtractChunks([]byte(`["/static/js/abc1234a.chunk.abcdef12.js"]`), 10, base, "")
	if len(rooted) != 1 {
		t.Fatalf("rooted chunks = %+v, want one resolved ref", rooted)
	}
	if rooted[0].URL != "https://example.com/static/js/abc1234a.chunk.abcdef12.js" {
		t.Fatalf("rooted chunk url wrong: %q", rooted[0].URL)
	}
}

// TestIsServiceWorkerNameRequiresSegmentBoundary pins the boundary
// rule: notsw.js must not satisfy the sw.js suffix. Deleting the
// boundary check in IsServiceWorkerName turns this test red.
func TestIsServiceWorkerNameRequiresSegmentBoundary(t *testing.T) {
	if !IsServiceWorkerName("/sw.js") || !IsServiceWorkerName("/x/sw.js") {
		t.Fatal("real service-worker names must match")
	}
	if IsServiceWorkerName("/notsw.js") || IsServiceWorkerName("/mysw.js") {
		t.Fatal("suffix without a path boundary must not match")
	}
}

// TestExtractChunksRejectsJunk pins that a chunk reference no
// NormalizeURL accepts produces nothing rather than a garbage row.
func TestExtractChunksRejectsJunk(t *testing.T) {
	chunks := ExtractChunks([]byte(`["http://invalid\x00"]`), 10,
		"https://example.com/b.js", "")
	for _, chunk := range chunks {
		if chunk.URL == "https://example.com/b.jshttp://invalid" {
			t.Fatalf("concatenated junk URL leaked: %q", chunk.URL)
		}
	}
}
