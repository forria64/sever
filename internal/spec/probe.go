// Package spec probes signature-listed API specification paths and
// parses the documents into route, parameter, and endpoint findings.
package spec

import (
	"context"
	"encoding/json"
	"sort"
	"strings"

	yaml "go.yaml.in/yaml/v4"

	"github.com/forria64/sever/internal/extract"
	"github.com/forria64/sever/internal/fetch"
	"github.com/forria64/sever/internal/pacing"
	"github.com/forria64/sever/internal/signatures"
	"github.com/forria64/sever/internal/store"
)

// SpecProbeLimits bounds the spec probing stage.
type SpecProbeLimits struct {
	Enabled           bool
	MaxHosts          int
	MaxPathsPerHost   int
	MaxBodyBytes      int64
	MaxRoutes         int
	MaxParamsPerRoute int
	RatePerSecond     float64
	Burst             int
	Jitter            float64
}

// SpecFinding is one discovered spec/doc surface with parsed rows.
type SpecFinding struct {
	Spec   store.Spec
	Routes []store.SpecRoute
	Params []store.PageParam
	// Endpoints are string-literal endpoints mined from the spec
	// body itself; unparsed metadata documents (issuer metadata,
	// protected-resource records) name their endpoints this way.
	Endpoints []extract.EndpointHit
	Parsed    bool
}

type specDocument struct {
	Openapi string `json:"openapi" yaml:"openapi"`
	Swagger string `json:"swagger" yaml:"swagger"`
	Info    struct {
		Title   string `json:"title" yaml:"title"`
		Version string `json:"version" yaml:"version"`
	} `json:"info" yaml:"info"`
	Servers []struct {
		URL string `json:"url" yaml:"url"`
	} `json:"servers" yaml:"servers"`
	Host       string                   `json:"host" yaml:"host"`
	BasePath   string                   `json:"basePath" yaml:"basePath"`
	Paths      map[string]specPathItem  `json:"paths" yaml:"paths"`
	Security   []map[string][]string    `json:"security" yaml:"security"`
	Components specComponents           `json:"components" yaml:"components"`
	Parameters map[string]specParameter `json:"parameters" yaml:"parameters"`
}

type specComponents struct {
	Parameters map[string]specParameter `json:"parameters" yaml:"parameters"`
	PathItems  map[string]specPathItem  `json:"pathItems" yaml:"pathItems"`
}

type specPathItem struct {
	Ref        string          `json:"$ref" yaml:"$ref"`
	Parameters []specParameter `json:"parameters" yaml:"parameters"`
	Get        *specOperation  `json:"get" yaml:"get"`
	Put        *specOperation  `json:"put" yaml:"put"`
	Post       *specOperation  `json:"post" yaml:"post"`
	Delete     *specOperation  `json:"delete" yaml:"delete"`
	Options    *specOperation  `json:"options" yaml:"options"`
	Head       *specOperation  `json:"head" yaml:"head"`
	Patch      *specOperation  `json:"patch" yaml:"patch"`
	Trace      *specOperation  `json:"trace" yaml:"trace"`
}

type specOperation struct {
	Parameters []specParameter       `json:"parameters" yaml:"parameters"`
	Security   []map[string][]string `json:"security" yaml:"security"`
}

type specParameter struct {
	Ref    string `json:"$ref" yaml:"$ref"`
	Name   string `json:"name" yaml:"name"`
	In     string `json:"in" yaml:"in"`
	Type   string `json:"type" yaml:"type"`
	Schema struct {
		Type string `json:"type" yaml:"type"`
	} `json:"schema" yaml:"schema"`
}

// SpecProbeResult carries the findings and coverage counts from one
// probe pass.
type SpecProbeResult struct {
	Findings         []SpecFinding
	HostsProbed      int
	HostsSkipped     int
	PathsSkipped     int
	RoutesSkipped    int
	ParamsSkipped    int
	EndpointsSkipped int
	BodiesTruncated  int
}

// ProbeSpecs probes the signature-listed spec paths on the supplied
// hosts. The caller has already selected and capped the hosts; the
// predicate re-checks scope per host before any request.
func ProbeSpecs(
	ctx context.Context, client *fetch.Client, sigs *signatures.Sets,
	limits SpecProbeLimits, hosts []string, inScope func(string) bool,
) (SpecProbeResult, error) {
	var result SpecProbeResult
	if !limits.Enabled || client == nil || sigs == nil || len(sigs.APISpecPaths) == 0 {
		return result, nil
	}
	if limits.MaxHosts > 0 && len(hosts) > limits.MaxHosts {
		result.HostsSkipped = len(hosts) - limits.MaxHosts
		hosts = hosts[:limits.MaxHosts]
	}
	throttle := pacing.NewThrottle(limits.RatePerSecond, limits.Burst, limits.Jitter)
	for _, host := range hosts {
		if ctx.Err() != nil {
			return result, ctx.Err()
		}
		if inScope != nil && !inScope(host) {
			continue
		}
		paths := sigs.APISpecPaths
		if limits.MaxPathsPerHost > 0 && len(paths) > limits.MaxPathsPerHost {
			result.PathsSkipped += len(paths) - limits.MaxPathsPerHost
			paths = paths[:limits.MaxPathsPerHost]
		}
		for _, entry := range paths {
			if ctx.Err() != nil {
				return result, ctx.Err()
			}
			if err := throttle.Wait(ctx); err != nil {
				if ctx.Err() != nil {
					return result, ctx.Err()
				}
				return result, err
			}
			target := "https://" + host + entry.Path
			fetched, err := client.GetWithCap(ctx, target, limits.MaxBodyBytes)
			if err != nil {
				if ctx.Err() != nil {
					return result, ctx.Err()
				}
				continue
			}
			if fetched.StatusCode < 200 || fetched.StatusCode >= 300 {
				continue
			}
			// A 2xx HTML answer on a spec path is an SPA catch-all
			// page answering every path, never a spec: record nothing.
			if strings.Contains(strings.ToLower(fetched.ContentType), "text/html") {
				continue
			}
			if fetched.Truncated {
				result.BodiesTruncated++
			}
			finding := SpecFinding{Spec: store.Spec{
				Hostname: host, URL: target, Kind: entry.Kind,
				StatusCode: fetched.StatusCode,
			}}
			if entry.Kind == "openapi" || entry.Kind == "swagger" {
				parsed, routes, params, format, routesSkipped, paramsSkipped := parseSpecDocumentCounts(
					fetched.Body, limits.MaxRoutes, limits.MaxParamsPerRoute)
				if parsed.Spec.Kind == "" || parsed.Spec.Kind != entry.Kind {
					// The body parses as neither a spec or as the
					// wrong declared dialect. Fail closed - no spec
					// row and no endpoint mining over non-spec content.
					continue
				}
				result.RoutesSkipped += routesSkipped
				result.ParamsSkipped += paramsSkipped
				finding.Parsed = true
				finding.Spec.Format = format
				finding.Spec.Title = parsed.Spec.Title
				finding.Spec.SpecVersion = parsed.Spec.SpecVersion
				finding.Spec.APIVersion = parsed.Spec.APIVersion
				finding.Spec.RouteCount = len(routes)
				finding.Spec.ServerCount = parsed.Spec.ServerCount
				finding.Spec.Kind = parsed.Spec.Kind
				finding.Routes = routes
				finding.Params = params
			} else {
				if len(strings.TrimSpace(string(fetched.Body))) == 0 {
					continue
				}
				// Unparsed kinds carry the media type as format
				// evidence, so a status-only row is distinguishable
				// from a verified one.
				finding.Spec.Format = extract.DocTypeFromContentType(fetched.ContentType)
			}
			// Scope follows the endpoint's own host: an absolute
			// URL literal answers for itself, a hostless endpoint
			// is relative to the spec's host, which already passed
			// the scope predicate above. Mining happens either way.
			specHost := host
			findings, endpointsSkipped := extract.ExtractEndpointsCounted(
				fetched.Body, sigs, limits.MaxRoutes, func(endpoint string) bool {
					if inScope == nil {
						return true
					}
					if endpointHost := extract.URLHost(endpoint); endpointHost != "" {
						return inScope(endpointHost)
					}
					return inScope(specHost)
				})
			finding.Endpoints = findings
			result.EndpointsSkipped += endpointsSkipped
			result.Findings = append(result.Findings, finding)
		}
		result.HostsProbed++
	}
	return result, nil
}

type parsedSpec struct {
	Spec store.Spec
}

func parseSpecDocument(
	body []byte, maxRoutes, maxParamsPerRoute int,
) (parsedSpec, []store.SpecRoute, []store.PageParam, string) {
	parsed, routes, params, format, _, _ := parseSpecDocumentCounts(body, maxRoutes, maxParamsPerRoute)
	return parsed, routes, params, format
}

func parseSpecDocumentCounts(
	body []byte, maxRoutes, maxParamsPerRoute int,
) (parsedSpec, []store.SpecRoute, []store.PageParam, string, int, int) {
	routesSkipped := 0
	paramsSkipped := 0
	if len(body) == 0 {
		return parsedSpec{}, nil, nil, "", 0, 0
	}
	var doc specDocument
	format := ""
	trimmed := strings.TrimSpace(string(body))
	if strings.HasPrefix(trimmed, "{") {
		if err := json.Unmarshal(body, &doc); err == nil {
			format = "json"
		}
	}
	if format == "" {
		if err := yaml.Unmarshal(body, &doc); err == nil {
			format = "yaml"
		}
	}
	if format == "" {
		return parsedSpec{}, nil, nil, "", 0, 0
	}
	dialect := ""
	switch {
	case doc.Openapi != "":
		dialect = "openapi"
	case doc.Swagger != "":
		dialect = "swagger"
	default:
		return parsedSpec{}, nil, nil, "", 0, 0
	}
	result := parsedSpec{Spec: store.Spec{
		Kind:        "openapi",
		Title:       doc.Info.Title,
		SpecVersion: doc.Openapi,
		APIVersion:  doc.Info.Version,
		ServerCount: len(doc.Servers),
	}}
	if dialect == "swagger" {
		result.Spec.Kind = "swagger"
		result.Spec.SpecVersion = doc.Swagger
		if doc.Host != "" || doc.BasePath != "" {
			result.Spec.ServerCount = 1
		}
	}
	routes := []store.SpecRoute{}
	params := []store.PageParam{}
	seenParams := map[string]bool{}
	routeKeys := make([]string, 0, len(doc.Paths))
	for route := range doc.Paths {
		routeKeys = append(routeKeys, route)
	}
	sort.Strings(routeKeys)
	for _, route := range routeKeys {
		item := doc.Paths[route]
		if item.Ref != "" {
			if resolved, ok := doc.Components.PathItems[strings.TrimPrefix(item.Ref, "#/components/pathItems/")]; ok {
				item = resolved
			}
		}
		methods := []struct {
			name string
			op   *specOperation
		}{
			{"get", item.Get}, {"put", item.Put}, {"post", item.Post},
			{"delete", item.Delete}, {"options", item.Options}, {"head", item.Head},
			{"patch", item.Patch}, {"trace", item.Trace},
		}
		for _, method := range methods {
			if method.op == nil {
				continue
			}
			if maxRoutes > 0 && len(routes) >= maxRoutes {
				routesSkipped++
				continue
			}
			merged := mergeParameters(item.Parameters, method.op.Parameters,
				doc.Components.Parameters, doc.Parameters)
			var paramValues []string
			for index, param := range merged {
				if maxParamsPerRoute > 0 && len(paramValues) >= maxParamsPerRoute {
					paramsSkipped += len(merged) - index
					break
				}
				paramType := param.Type
				if paramType == "" {
					paramType = param.Schema.Type
				}
				paramValues = append(paramValues, param.Name+":"+param.In+":"+paramType)
				location := normalizeParamLocation(param.In)
				paramKey := param.Name + "\x00" + location
				if param.Name != "" && location != "" && !seenParams[paramKey] {
					seenParams[paramKey] = true
					params = append(params, store.PageParam{
						Name: param.Name, Location: location,
					})
				}
			}
			authNames := securityNames(method.op.Security, doc.Security)
			routes = append(routes, store.SpecRoute{
				SpecURL: "", Route: route, Method: strings.ToUpper(method.name),
				Params: strings.Join(paramValues, ","), Auth: strings.Join(authNames, ","),
			})
		}
	}
	return result, routes, params, format, routesSkipped, paramsSkipped
}

func mergeParameters(
	pathParams, opParams []specParameter,
	componentParams, swaggerParams map[string]specParameter,
) []specParameter {
	resolved := map[string]specParameter{}
	order := []string{}
	add := func(list []specParameter) {
		for _, raw := range list {
			param := resolveParameterRef(raw, componentParams, swaggerParams)
			if param.Name == "" {
				continue
			}
			key := param.Name + "\x00" + param.In
			if _, exists := resolved[key]; !exists {
				order = append(order, key)
			}
			resolved[key] = param
		}
	}
	add(pathParams)
	add(opParams)
	out := make([]specParameter, 0, len(order))
	for _, key := range order {
		out = append(out, resolved[key])
	}
	return out
}

func resolveParameterRef(
	param specParameter, componentParams, swaggerParams map[string]specParameter,
) specParameter {
	if param.Ref == "" {
		return param
	}
	const componentPrefix = "#/components/parameters/"
	if strings.HasPrefix(param.Ref, componentPrefix) {
		if resolved, ok := componentParams[strings.TrimPrefix(param.Ref, componentPrefix)]; ok {
			return resolved
		}
	}
	const swaggerPrefix = "#/parameters/"
	if strings.HasPrefix(param.Ref, swaggerPrefix) {
		if resolved, ok := swaggerParams[strings.TrimPrefix(param.Ref, swaggerPrefix)]; ok {
			return resolved
		}
	}
	return param
}

func normalizeParamLocation(in string) string {
	switch strings.ToLower(strings.TrimSpace(in)) {
	case "query", "path", "header", "cookie", "body":
		return strings.ToLower(strings.TrimSpace(in))
	case "formdata":
		return extract.ParamLocationForm
	default:
		return ""
	}
}

func securityNames(operation, global []map[string][]string) []string {
	seen := map[string]bool{}
	var names []string
	add := func(entries []map[string][]string) {
		for _, entry := range entries {
			for name := range entry {
				if name == "" || seen[name] {
					continue
				}
				seen[name] = true
				names = append(names, name)
			}
		}
	}
	if len(operation) > 0 {
		add(operation)
	} else {
		add(global)
	}
	sort.Strings(names)
	return names
}
