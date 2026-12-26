package surface

import (
	"regexp"
	"testing"

	"github.com/forria64/sever/internal/signatures"
)

// testRouteParsers mirrors the shipped base table: the same names,
// gates, priorities, and param styles the loader compiles from
// internal/signatures/base/route-parsers.toml.
func testRouteParsers() []signatures.RouteParser {
	return []signatures.RouteParser{
		{Name: "ember", Priority: 10, Style: signatures.ParamStyleName,
			Gate:    regexp.MustCompile(`@ember/|Ember\.`),
			Pattern: regexp.MustCompile(`\.route\(\s*["']([a-zA-Z0-9_\-./]+)["']`)},
		{Name: "react-router", Priority: 20, Style: signatures.ParamStyleColon,
			Pattern: regexp.MustCompile(`path:\s*["']([^"']*(?:\*|:[a-zA-Z_][a-zA-Z0-9_]*)[^"']*)["']`)},
		{Name: "angular", Priority: 30, Style: signatures.ParamStyleColon,
			Gate:    regexp.MustCompile(`@angular|ngModule`),
			Pattern: regexp.MustCompile(`path:\s*["']([^"']*(?::[a-zA-Z_][a-zA-Z0-9_]*|\*\*)?)["']`)},
		{Name: "vue-router", Priority: 40, Style: signatures.ParamStyleColon,
			Gate:    regexp.MustCompile(`createRouter|vue-router`),
			Pattern: regexp.MustCompile(`path:\s*["']([^"']*(?::[a-zA-Z_][a-zA-Z0-9_]*|\([^)]+\)[^"']*)?)["']`)},
		{Name: "nuxt", Priority: 50, Style: signatures.ParamStyleNone,
			Gate:    regexp.MustCompile(`__NUXT__`),
			Pattern: regexp.MustCompile(`["'](/_nuxt/routes/[a-zA-Z0-9_\-./]+)["']`)},
		{Name: "sveltekit", Priority: 60, Style: signatures.ParamStyleBracket,
			Gate: regexp.MustCompile(`__sveltekit|\.svelte-kit`),
			Pattern: regexp.MustCompile(
				`["'](/[a-zA-Z0-9_\-.\/\[\]]*(?:\[{1,2}[a-zA-Z_][a-zA-Z0-9_]*\]{1,2}` +
					`|\[\.\.\.[a-zA-Z_][a-zA-Z0-9_]*\])[a-zA-Z0-9_\-.\/\[\]]*)["']`)},
		{Name: "tanstack-router", Priority: 70, Style: signatures.ParamStyleDollar,
			Gate:    regexp.MustCompile(`@tanstack/router|createFileRoute`),
			Pattern: regexp.MustCompile(`["'](/[a-zA-Z0-9_\-.$/]*\$[a-zA-Z_][a-zA-Z0-9_]*[a-zA-Z0-9_\-.$/]*)["']`)},
		{Name: "solid-router", Priority: 80, Style: signatures.ParamStyleColon,
			Gate:    regexp.MustCompile(`@solidjs/router`),
			Pattern: regexp.MustCompile(`path[=:]\s*["']([^"']*:[a-zA-Z_][a-zA-Z0-9_]*[^"']*)["']`)},
	}
}

func testRouteSets() *signatures.Sets {
	return &signatures.Sets{RouteParsers: testRouteParsers()}
}

// TestExtractRoutesRejectsNonPathLiterals pins the live-target case:
// SVG path data from icons and minified code fragments matched by the
// framework heuristics must never become routes.
func TestExtractRoutesRejectsNonPathLiterals(t *testing.T) {
	body := []byte(`path:"M10.083 4.248a2.322 2.322 0 0 0-.392-.787"` +
		` path:"/shop/:category"` +
		` path:"` + longCodeFragment() + `"`)
	hits := ExtractRoutes(body, testRouteSets(), 100)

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
	hits := ExtractRoutes(body, testRouteSets(), 10)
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
	if hits := ExtractRoutes(body, testRouteSets(), 10); len(hits) != 0 {
		t.Fatalf("non-JSON body produced routes: %+v", hits)
	}
}

// TestExtractRoutesSvelteKitBracketParams pins the SvelteKit branch:
// bracket-parameter route ids become sveltekit routes only with the
// runtime fingerprint present, with optional [[param]] and rest
// [...param] spellings summarized in the params field.
func TestExtractRoutesSvelteKitBracketParams(t *testing.T) {
	body := []byte(`x="__sveltekit_1ab" routes={"/users/[id]":1,` +
		`"/docs/[[lang]]/start":1,"/files/[...path]":1,"/static/plain":1}`)
	hits := ExtractRoutes(body, testRouteSets(), 10)
	if len(hits) != 3 {
		t.Fatalf("hits = %+v, want the three parameterized routes", hits)
	}
	if hits[0].Route != "/users/[id]" || hits[0].Params != "id" {
		t.Fatalf("required param wrong: %+v", hits[0])
	}
	if hits[1].Route != "/docs/[[lang]]/start" || hits[1].Params != "lang" {
		t.Fatalf("optional param wrong: %+v", hits[1])
	}
	if hits[2].Route != "/files/[...path]" || hits[2].Params != "...path" {
		t.Fatalf("rest param wrong: %+v", hits[2])
	}
}

// TestExtractRoutesSvelteKitNeedsFingerprint pins the gate: a plain-text
// bracket route with no framework evidence and no JSON-manifest shape
// must not become a route.
func TestExtractRoutesSvelteKitNeedsFingerprint(t *testing.T) {
	body := []byte(`x="/blog/[slug]" y="/users/[id]"`)
	if hits := ExtractRoutes(body, testRouteSets(), 10); len(hits) != 0 {
		t.Fatalf("ungated bracket routes accepted: %+v", hits)
	}
}

// TestExtractRoutesTanStackDollarParams pins the TanStack Router
// branch: $param segments become tanstack-router routes only with the
// router package evidence present.
func TestExtractRoutesTanStackDollarParams(t *testing.T) {
	body := []byte(`import("@tanstack/router")` +
		` r={from:"/users/$user/posts/$post",to:"/about"};`)
	hits := ExtractRoutes(body, testRouteSets(), 10)
	if len(hits) != 1 || hits[0].Route != "/users/$user/posts/$post" {
		t.Fatalf("hits = %+v", hits)
	}
	if hits[0].Framework != "tanstack-router" || hits[0].Params != "$user,$post" {
		t.Fatalf("route wrong: %+v", hits[0])
	}
}

// TestExtractRoutesSolidRouterGate pins the Solid Router branch: the
// path-literal shape matches several frameworks, so only the package
// evidence promotes it to solid-router routes.
func TestExtractRoutesSolidRouterGate(t *testing.T) {
	body := []byte(`from "@solidjs/router"` +
		` <Route path="/gallery/:album/edit" component={Edit}/>;`)
	hits := ExtractRoutes(body, testRouteSets(), 10)
	if len(hits) != 1 || hits[0].Framework != "solid-router" {
		t.Fatalf("hits = %+v", hits)
	}
	if hits[0].Route != "/gallery/:album/edit" || hits[0].Params != ":album" {
		t.Fatalf("route wrong: %+v", hits[0])
	}
}

// TestExtractRoutesEmberRouteNames pins the Ember branch: the
// this.route("name") DSL names routes, the recorded route is the
// conventional URL path of that name, and the DSL branch wins before
// the react-router shape its path options are identical to.
func TestExtractRoutesEmberRouteNames(t *testing.T) {
	body := []byte(`Ember.Router.extend({` +
		`this.route('workspace', {path: '/w/:id'}); this.route("account.settings");})`)
	hits := ExtractRoutes(body, testRouteSets(), 10)
	if len(hits) != 2 {
		t.Fatalf("hits = %+v, want both route names", hits)
	}
	if hits[0].Route != "/workspace" || hits[0].Framework != "ember" {
		t.Fatalf("first route wrong: %+v", hits[0])
	}
	if hits[1].Route != "/account.settings" {
		t.Fatalf("dotted name wrong: %+v", hits[1])
	}
}

// TestExtractRoutesNilSetKeepsManifestFallback pins nil-safety: a nil
// signature set skips parser extraction but keeps the structural Next
// manifest fallback, never a panic.
func TestExtractRoutesNilSetKeepsManifestFallback(t *testing.T) {
	body := []byte(`{"/pricing":{},"/blog/[slug]":{}}`)
	hits := ExtractRoutes(body, nil, 10)
	if len(hits) != 2 || hits[0].Framework != "next-manifest" {
		t.Fatalf("hits = %+v, want the manifest fallback", hits)
	}
}

func longCodeFragment() string {
	fragment := "/t);return new Qi(e)"
	for i := 0; i < 40; i++ {
		fragment += ".path.toString(),ji.isDocumentKey"
	}
	return fragment
}
