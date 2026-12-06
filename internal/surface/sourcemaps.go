package surface

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// RouteHit is one framework route with parameter shapes.
type RouteHit struct {
	Route     string
	Params    string
	Framework string
}

// Framework route parsers over the regex fallback. Each parser returns
// hits or nothing; the first match's framework wins.
var reactRouterPattern = regexp.MustCompile(
	`path:\s*["']([^"']*(?:\*|:[a-zA-Z_][a-zA-Z0-9_]*)[^"']*)["']`)
var vueRouterPattern = regexp.MustCompile(
	`path:\s*["']([^"']*(?::[a-zA-Z_][a-zA-Z0-9_]*|\([^)]+\)[^"']*)?)["']`)
var nuxtPattern = regexp.MustCompile(`["'](/_nuxt/routes/[a-zA-Z0-9_\-./]+)["']`)
var angularPattern = regexp.MustCompile(
	`path:\s*["']([^"']*(?::[a-zA-Z_][a-zA-Z0-9_]*|\*\*)?)["']`)

// maxRouteLength caps an accepted route string; longer captures are
// code fragments, not routes (hardcoded law).
const maxRouteLength = 200

// routeShaped is the acceptance rule for a route string: a bounded,
// whitespace-free path starting with a slash. Everything else is
// string-literal noise such as SVG path data or minified code.
func routeShaped(route string) bool {
	if !strings.HasPrefix(route, "/") || len(route) > maxRouteLength {
		return false
	}
	return !strings.ContainsAny(route, " \t\n\r")
}

// ExtractRoutes tries framework parsers in order, each gated on its
// own framework evidence. max caps the output.
func ExtractRoutes(body []byte, bundler string, max int) []RouteHit {
	text := string(body)
	var hits []RouteHit
	seen := map[string]bool{}
	add := func(route, params, framework string) {
		if !routeShaped(route) || seen[route+framework] || len(hits) >= max {
			return
		}
		seen[route+framework] = true
		hits = append(hits, RouteHit{Route: route, Params: params, Framework: framework})
	}

	if reactRouterPattern.MatchString(text) {
		for _, match := range reactRouterPattern.FindAllStringSubmatch(text, max) {
			params := routeParams(match[1])
			add(match[1], params, "react-router")
		}
	}
	if len(hits) == 0 && vueRouterPattern.MatchString(text) &&
		// The vue branch needs vue-router evidence of its own: the
		// path-literal shape alone is shared with every bundler.
		(strings.Contains(text, "createRouter") || strings.Contains(text, "vue-router")) {
		for _, match := range vueRouterPattern.FindAllStringSubmatch(text, max) {
			params := routeParams(match[1])
			add(match[1], params, "vue-router")
		}
	}
	if len(hits) == 0 && strings.Contains(text, "__NUXT__") {
		for _, match := range nuxtPattern.FindAllStringSubmatch(text, max) {
			add(match[1], "", "nuxt")
		}
	}
	if len(hits) == 0 && angularPattern.MatchString(text) &&
		(strings.Contains(text, "@angular") || strings.Contains(text, "ngModule")) {
		for _, match := range angularPattern.FindAllStringSubmatch(text, max) {
			params := routeParams(match[1])
			add(match[1], params, "angular")
		}
	}

	// Next.js build manifests are JSON route maps.
	if len(hits) == 0 && bundler == "webpack" {
		if manifest := nextManifestRoutes(body, max); manifest != nil {
			hits = append(hits, manifest...)
		}
	}
	return hits
}

// nextManifestRoutes parses Next.js build manifests: JSON objects whose
// keys are page routes. Route-shaped keys only, sorted for deterministic
// output under the cap.
func nextManifestRoutes(body []byte, max int) []RouteHit {
	var manifest map[string]any
	if err := json.Unmarshal(body, &manifest); err != nil {
		return nil
	}
	var keys []string
	for key := range manifest {
		if routeShaped(key) {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	if len(keys) > max {
		keys = keys[:max]
	}
	hits := make([]RouteHit, 0, len(keys))
	for _, key := range keys {
		hits = append(hits, RouteHit{Route: key, Params: "", Framework: "next-manifest"})
	}
	return hits
}

// routeParams summarizes the parameter shapes in one route string.
func routeParams(route string) string {
	pattern := regexp.MustCompile(`:[a-zA-Z_][a-zA-Z0-9_]*|\*\*|\*`)
	params := pattern.FindAllString(route, -1)
	return strings.Join(params, ",")
}

// ExtractSourceMapURL reads the sourceMappingURL comment (tail only).
var sourceMapURLPattern = regexp.MustCompile(
	`sourceMappingURL=(data:application/json[^,\s]*,([^\s]+)|[^\s]+)`)

// ExtractSourceMapURL returns the inline payload or the external map
// URL reference from the bundle tail.
func ExtractSourceMapURL(tail []byte) (inlinePayload string, mapURL string, ok bool) {
	match := sourceMapURLPattern.FindSubmatch(tail)
	if match == nil {
		return "", "", false
	}
	if match[2] != nil {
		// Inline base64 payload.
		decoded, err := decodeBase64(string(match[2]))
		if err != nil {
			return "", string(match[1]), true
		}
		return decoded, "", true
	}
	return "", strings.TrimSpace(string(match[1])), true
}

// decodeBase64 decodes an inline sourceMappingURL payload, tolerating
// both standard and URL-safe alphabets.
func decodeBase64(payload string) (string, error) {
	payload = strings.TrimSpace(payload)
	if decoded, err := base64.StdEncoding.DecodeString(payload); err == nil {
		return string(decoded), nil
	}
	decoded, err := base64.URLEncoding.DecodeString(payload)
	if err != nil {
		return "", fmt.Errorf("decoding inline source map: %w", err)
	}
	return string(decoded), nil
}

// DecodeSourceMap parses a source map body and returns the source
// count; secrets are mined by the caller over sourcesContent.
func DecodeSourceMap(body []byte) (int, []string, error) {
	var sourceMap struct {
		Sources        []string `json:"sources"`
		SourcesContent []string `json:"sourcesContent"`
	}
	if err := json.Unmarshal(body, &sourceMap); err != nil {
		return 0, nil, fmt.Errorf("parsing source map: %w", err)
	}
	return len(sourceMap.Sources), sourceMap.SourcesContent, nil
}
