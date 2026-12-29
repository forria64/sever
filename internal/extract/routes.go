package extract

import (
	"encoding/json"
	"regexp"
	"sort"
	"strings"

	"github.com/forria64/sever/internal/signatures"
)

// RouteHit is one framework route with parameter shapes.
type RouteHit struct {
	Route     string
	Params    string
	Framework string
}

// RouteCapPerSource bounds the routes extracted from one bundle body
// or rendered page body.
const RouteCapPerSource = 100

// maxRouteLength caps an accepted route string; longer captures are
// code fragments, not routes (hardcoded law).
const maxRouteLength = 200

// routeShaped is the acceptance rule for a route string: a bounded,
// whitespace-free path starting with a slash. Everything else is
// string-literal noise such as SVG path data or minified code.
func routeShaped(route string) bool {
	if !strings.HasPrefix(route, "/") || strings.HasPrefix(route, "//") ||
		len(route) > maxRouteLength {
		return false
	}
	return !strings.ContainsAny(route, " \t\n\r")
}

// ExtractRoutesCounted pulls routes and reports how many unique routes
// were skipped by the cap. A non-positive max disables extraction: no
// hits and zero skipped.
func ExtractRoutesCounted(body []byte, sets *signatures.Sets, max int) ([]RouteHit, int) {
	if max <= 0 {
		return nil, 0
	}
	text := string(body)
	var hits []RouteHit
	seen := map[string]bool{}
	skipped := 0
	add := func(route, params, framework string) bool {
		if !routeShaped(route) {
			return true
		}
		key := route + framework
		if seen[key] {
			return true
		}
		seen[key] = true
		if len(hits) >= max {
			skipped++
			return skipped < countedSkipWindow
		}
		hits = append(hits, RouteHit{Route: route, Params: params, Framework: framework})
		return true
	}
	if sets == nil {
		manifest, manifestSkipped := nextManifestRoutes(body, max)
		return append(hits, manifest...), manifestSkipped
	}
	for _, parser := range sets.RouteParsers {
		if parser.Gate != nil && !parser.Gate.MatchString(text) {
			continue
		}
		forEachMatch(parser.Pattern, text, func(loc []int) bool {
			if len(loc) < 4 || loc[2] < 0 || loc[3] < 0 {
				return true
			}
			route, params := routeFromCapture(text[loc[2]:loc[3]], parser.Style)
			return add(route, params, parser.Name)
		})
		if len(hits) > 0 || skipped >= countedSkipWindow {
			return hits, skipped
		}
	}
	manifest, manifestSkipped := nextManifestRoutes(body, max)
	hits = append(hits, manifest...)
	return hits, skipped + manifestSkipped
}

// ExtractRoutes pulls client-side framework routes out of a bundle
// body through the signature route parsers: priority-ordered cascade,
// the first parser whose gate (if any) matches and whose pattern
// produces route-shaped hits wins. The Next.js JSON build manifest is
// the structural fallback in code - a JSON object whose keys are page
// routes, not a regex-shaped literal. max caps the output.
func ExtractRoutes(body []byte, sets *signatures.Sets, max int) []RouteHit {
	hits, _ := ExtractRoutesCounted(body, sets, max)
	return hits
}

// routeFromCapture applies the parser's param style: the summarizer
// for the route's parameter markers, plus the name-style rewrite that
// turns a DSL route name into its conventional URL path.
func routeFromCapture(capture string, style signatures.ParamStyle) (string, string) {
	switch style {
	case signatures.ParamStyleName:
		return "/" + strings.Trim(capture, "/"), ""
	case signatures.ParamStyleDollar:
		return capture, dollarParams(capture)
	case signatures.ParamStyleBracket:
		return capture, bracketParams(capture)
	case signatures.ParamStyleColon:
		return capture, routeParams(capture)
	default:
		return capture, ""
	}
}

// nextManifestRoutes parses Next.js build manifests: JSON objects whose
// keys are page routes. Route-shaped keys only, sorted for deterministic
// output under the cap. RawMessage values keep the same key extraction
// without allocating the value trees.
func nextManifestRoutes(body []byte, max int) ([]RouteHit, int) {
	if max <= 0 {
		return nil, 0
	}
	var manifest map[string]json.RawMessage
	if err := json.Unmarshal(body, &manifest); err != nil {
		return nil, 0
	}
	var keys []string
	for key := range manifest {
		if routeShaped(key) {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	skipped := 0
	if len(keys) > max {
		skipped = len(keys) - max
		if skipped > countedSkipWindow {
			skipped = countedSkipWindow
		}
		keys = keys[:max]
	}
	hits := make([]RouteHit, 0, len(keys))
	for _, key := range keys {
		hits = append(hits, RouteHit{Route: key, Params: "", Framework: "next-manifest"})
	}
	return hits, skipped
}

// routeParams summarizes the parameter shapes in one route string.
var routeParamsPattern = regexp.MustCompile(`:[a-zA-Z_][a-zA-Z0-9_]*|\*\*|\*`)

func routeParams(route string) string {
	params := routeParamsPattern.FindAllString(route, -1)
	return strings.Join(params, ",")
}

// bracketParams summarizes SvelteKit bracket parameters, including
// the optional [[param]] and rest [...param] spellings.
var bracketParamsPattern = regexp.MustCompile(
	`\[{1,2}([a-zA-Z_][a-zA-Z0-9_]*)\]{1,2}|\[\.\.\.([a-zA-Z_][a-zA-Z0-9_]*)\]`)

func bracketParams(route string) string {
	var params []string
	for _, match := range bracketParamsPattern.FindAllStringSubmatch(route, -1) {
		name := match[1]
		if name == "" {
			name = "..." + match[2]
		}
		params = append(params, name)
	}
	return strings.Join(params, ",")
}

// dollarParams summarizes TanStack Router $param segments.
var dollarParamsPattern = regexp.MustCompile(`\$[a-zA-Z_][a-zA-Z0-9_]*`)

func dollarParams(route string) string {
	params := dollarParamsPattern.FindAllString(route, -1)
	return strings.Join(params, ",")
}
