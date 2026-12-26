package spec

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/forria64/sever/internal/extract"
	"github.com/forria64/sever/internal/fetch"
	"github.com/forria64/sever/internal/signatures"
)

func TestParseOpenAPIDocument(t *testing.T) {
	body := []byte(`{
  "openapi": "3.0.3",
  "info": {"title": "Example API", "version": "2.4.0"},
  "servers": [{"url": "https://api.example.com"}],
  "components": {
    "parameters": {
      "Limit": {"name": "limit", "in": "query", "schema": {"type": "integer"}}
    },
    "securitySchemes": {"bearer": {"type": "http"}}
  },
  "paths": {
    "/v1/orders/{id}": {
      "parameters": [{"name": "id", "in": "path", "required": true, "schema": {"type": "string"}}],
      "get": {
        "security": [{"bearer": []}],
        "parameters": [{"$ref": "#/components/parameters/Limit"}]
      },
      "post": {"parameters": [{"name": "url", "in": "query", "schema": {"type": "string"}}]}
    }
  }
}`)
	parsed, routes, params, format := parseSpecDocument(body, 100, 10)
	if format != "json" || parsed.Spec.Kind != "openapi" {
		t.Fatalf("parsed = %+v format=%q", parsed, format)
	}
	if parsed.Spec.Title != "Example API" || parsed.Spec.APIVersion != "2.4.0" ||
		parsed.Spec.SpecVersion != "3.0.3" || parsed.Spec.ServerCount != 1 {
		t.Fatalf("spec metadata wrong: %+v", parsed.Spec)
	}
	if len(routes) != 2 {
		t.Fatalf("routes = %+v, want 2", routes)
	}
	if routes[0].Method != "GET" || routes[0].Auth != "bearer" {
		t.Fatalf("get route wrong: %+v", routes[0])
	}
	if !strings.Contains(routes[0].Params, "limit:query:integer") ||
		!strings.Contains(routes[0].Params, "id:path:string") {
		t.Fatalf("resolved route params wrong: %+v", routes[0])
	}
	if !strings.Contains(routes[1].Params, "url:query:string") ||
		!strings.Contains(routes[1].Params, "id:path:string") {
		t.Fatalf("post route params wrong: %+v", routes[1])
	}
	if len(params) != 3 {
		t.Fatalf("params = %+v, want exactly id, limit, and url entries", params)
	}
	want := map[string]string{
		"id": extract.ParamLocationPath, "limit": extract.ParamLocationQuery,
		"url": extract.ParamLocationQuery,
	}
	for _, param := range params {
		if want[param.Name] != param.Location {
			t.Fatalf("param %q location = %q, want %q", param.Name, param.Location, want[param.Name])
		}
		delete(want, param.Name)
	}
	if len(want) != 0 {
		t.Fatalf("missing params: %v", want)
	}
}

func TestParseSwagger2Document(t *testing.T) {
	body := []byte(`
swagger: "2.0"
info:
  title: Legacy API
  version: "1.0"
host: api.example.com
basePath: /api
securityDefinitions:
  api_key:
    type: apiKey
paths:
  /users:
    get:
      security:
        - api_key: []
      parameters:
        - name: form
          in: formData
          type: string
`)
	parsed, routes, params, format := parseSpecDocument(body, 100, 10)
	if format != "yaml" || parsed.Spec.Kind != "swagger" {
		t.Fatalf("parsed = %+v format=%q", parsed, format)
	}
	if parsed.Spec.SpecVersion != "2.0" || parsed.Spec.ServerCount != 1 {
		t.Fatalf("swagger metadata wrong: %+v", parsed.Spec)
	}
	if len(routes) != 1 || routes[0].Method != "GET" || routes[0].Auth != "api_key" {
		t.Fatalf("routes = %+v", routes)
	}
	if len(params) != 1 || params[0].Location != extract.ParamLocationForm {
		t.Fatalf("formData mapping wrong: %+v", params)
	}
}

func TestParseSpecDocumentMarksBadInputEmpty(t *testing.T) {
	parsed, routes, params, format := parseSpecDocument([]byte("not a spec"), 10, 2)
	if parsed.Spec.Kind != "" || routes != nil || params != nil || format != "" {
		t.Fatalf("bad input parsed: %+v %+v %+v %q", parsed, routes, params, format)
	}
}

func TestProbeSpecsDisabled(t *testing.T) {
	got, err := ProbeSpecs(t.Context(), nil, nil, SpecProbeLimits{Enabled: false}, nil, nil)
	if err != nil || len(got.Findings) != 0 {
		t.Fatalf("disabled probe returned %+v, %v", got, err)
	}
}

// TestProbeSpecsRecordsOnlySuccess pins the recording rule: a spec path
// answering outside 2xx is a miss, not a spec row - a 404 must never
// enter the specs table carrying a spec kind it does not have.
func TestProbeSpecsRecordsOnlySuccess(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer server.Close()
	host := server.Listener.Addr().String()
	client := fetch.New(fetch.Config{Timeout: 5 * time.Second, MaxBodyBytes: 1024})
	client.HTTP.Transport = &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	sigs := &signatures.Sets{APISpecPaths: []signatures.APISpecPath{
		{Name: "openapi-json", Path: "/openapi.json", Kind: "openapi"},
	}}
	result, probeErr := ProbeSpecs(t.Context(), client, sigs,
		SpecProbeLimits{Enabled: true, MaxBodyBytes: 1024, RatePerSecond: 1000,
			Burst: 10, MaxRoutes: 100}, []string{host}, nil)
	if probeErr != nil {
		t.Fatal(probeErr)
	}
	findings := result.Findings
	if len(findings) != 0 {
		t.Fatalf("404 probe recorded findings: %+v", findings)
	}
}

// TestProbeSpecsRejectsHTMLCatchAllAndRecordsTypedJSON pins the
// non-parseable-kind recording rule: a 200 HTML answer on a spec path
// is an SPA catch-all and records nothing, while a 200 JSON answer
// records with the media type as format evidence and mines the body
// for endpoint literals.
func TestProbeSpecsRejectsHTMLCatchAllAndRecordsTypedJSON(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/graphql" {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte("<html><body>app shell</body></html>"))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"credential_endpoint": "https://api.example.com/v1/credential"}`))
	}))
	defer server.Close()
	host := server.Listener.Addr().String()
	client := fetch.New(fetch.Config{Timeout: 5 * time.Second, MaxBodyBytes: 1024})
	client.HTTP.Transport = &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	sigs := &signatures.Sets{
		APISpecPaths: []signatures.APISpecPath{
			{Name: "graphql", Path: "/graphql", Kind: "graphql"},
			{Name: "oid4vci", Path: "/.well-known/openid-credential-issuer", Kind: "oid4vci"},
		},
		EndpointPatterns: testEndpointPatterns(),
	}
	result, probeErr := ProbeSpecs(t.Context(), client, sigs,
		SpecProbeLimits{Enabled: true, MaxBodyBytes: 1024, RatePerSecond: 1000,
			Burst: 10, MaxRoutes: 100}, []string{host}, nil)
	if probeErr != nil {
		t.Fatal(probeErr)
	}
	findings := result.Findings
	if len(findings) != 1 {
		t.Fatalf("findings = %+v, want only the JSON spec row", findings)
	}
	spec := findings[0].Spec
	if spec.Kind != "oid4vci" || spec.Format != "data" {
		t.Fatalf("spec row wrong: %+v", spec)
	}
	if len(findings[0].Endpoints) != 1 ||
		findings[0].Endpoints[0].Endpoint != "https://api.example.com/v1/credential" {
		t.Fatalf("endpoints = %+v, want the mined credential endpoint", findings[0].Endpoints)
	}
}

// TestProbeSpecsDropsUnparsedOpenAPIBody pins the fail-closed parse
// rule for openapi/swagger kinds: a 2xx body that parses as neither
// dialect (an SPA shell served under a spec path) records no spec row
// and mines no endpoint literals - a phantom spec row must never enter
// the specs table.
func TestProbeSpecsDropsUnparsedOpenAPIBody(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"not": "a spec", "app": "shell"}`))
	}))
	defer server.Close()
	host := server.Listener.Addr().String()
	client := fetch.New(fetch.Config{Timeout: 5 * time.Second, MaxBodyBytes: 1024})
	client.HTTP.Transport = &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	sigs := &signatures.Sets{
		APISpecPaths: []signatures.APISpecPath{
			{Name: "openapi-json", Path: "/openapi.json", Kind: "openapi"},
			{Name: "swagger-json", Path: "/swagger.json", Kind: "swagger"},
		},
		EndpointPatterns: testEndpointPatterns(),
	}
	result, probeErr := ProbeSpecs(t.Context(), client, sigs,
		SpecProbeLimits{Enabled: true, MaxBodyBytes: 1024, RatePerSecond: 1000,
			Burst: 10, MaxRoutes: 100}, []string{host}, nil)
	if probeErr != nil {
		t.Fatal(probeErr)
	}
	findings := result.Findings
	if len(findings) != 0 {
		t.Fatalf("unparsed spec bodies recorded findings: %+v", findings)
	}
}

// TestProbeSpecsScopeFollowsEndpointHost pins the scope rule for
// endpoints mined from spec bodies: an absolute-URL literal answers for
// its own host, never inheriting the spec host's in-scope decision.
func TestProbeSpecsScopeFollowsEndpointHost(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"credential_endpoint": "https://other.example.com/v1/x"}`))
	}))
	defer server.Close()
	host := server.Listener.Addr().String()
	client := fetch.New(fetch.Config{Timeout: 5 * time.Second, MaxBodyBytes: 1024})
	client.HTTP.Transport = &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	sigs := &signatures.Sets{
		APISpecPaths: []signatures.APISpecPath{
			{Name: "oid4vci", Path: "/.well-known/openid-credential-issuer", Kind: "oid4vci"},
		},
		EndpointPatterns: testEndpointPatterns(),
	}
	result, probeErr := ProbeSpecs(t.Context(), client, sigs,
		SpecProbeLimits{Enabled: true, MaxBodyBytes: 1024, RatePerSecond: 1000,
			Burst: 10, MaxRoutes: 100}, []string{host}, func(h string) bool {
			return h == host
		})
	if probeErr != nil {
		t.Fatal(probeErr)
	}
	findings := result.Findings
	if len(findings) != 1 || len(findings[0].Endpoints) != 1 {
		t.Fatalf("findings = %+v", findings)
	}
	if findings[0].Endpoints[0].InScope {
		t.Fatalf("cross-host endpoint stamped in-scope: %+v", findings[0].Endpoints[0])
	}
}

// TestProbeSpecsEnforcesHostCap pins MaxHosts enforcement inside
// ProbeSpecs: a caller that forgets the cap still gets one bounded.
func TestProbeSpecsEnforcesHostCap(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"openapi": "3.0.0"}`))
	}))
	defer server.Close()
	host := server.Listener.Addr().String()
	client := fetch.New(fetch.Config{Timeout: 5 * time.Second, MaxBodyBytes: 1024})
	client.HTTP.Transport = &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	sigs := &signatures.Sets{APISpecPaths: []signatures.APISpecPath{
		{Name: "openapi-json", Path: "/openapi.json", Kind: "openapi"},
	}}
	result, probeErr := ProbeSpecs(t.Context(), client, sigs,
		SpecProbeLimits{Enabled: true, MaxBodyBytes: 1024, MaxHosts: 1,
			RatePerSecond: 1000, Burst: 10, MaxRoutes: 100},
		[]string{host, host}, nil)
	if probeErr != nil {
		t.Fatal(probeErr)
	}
	findings := result.Findings
	if len(findings) != 1 {
		t.Fatalf("findings = %+v, want the cap of 1", findings)
	}
}
