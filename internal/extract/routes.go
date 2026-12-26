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

// ExtractRoutes pulls client-side framework routes out of a bundle
// body through the signature route parsers: priority-ordered cascade,
// the first parser whose gate (if any) matches and whose pattern
// produces route-shaped hits wins. The Next.js JSON build manifest is
// the structural fallback in code - a JSON object whose keys are page
// routes, not a regex-shaped literal. max caps the output.
func ExtractRoutes(body []byte, sets *signatures.Sets, max int) []RouteHit {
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
	if sets == nil {
		if manifest := nextManifestRoutes(body, max); manifest != nil {
			hits = append(hits, manifest...)
		}
		return hits
	}
	for _, parser := range sets.RouteParsers {
		if parser.Gate != nil && !parser.Gate.MatchString(text) {
			continue
		}
		for _, match := range parser.Pattern.FindAllStringSubmatch(text, max) {
			if len(match) < 2 {
				continue
			}
			route, params := routeFromCapture(match[1], parser.Style)
			add(route, params, parser.Name)
		}
		if len(hits) > 0 {
			return hits
		}
	}
	if manifest := nextManifestRoutes(body, max); manifest != nil {
		hits = append(hits, manifest...)
	}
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
func nextManifestRoutes(body []byte, max int) []RouteHit {
	var manifest map[string]json.RawMessage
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
