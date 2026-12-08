package surface

import (
	"encoding/json"
	"net/url"
	"regexp"
	"strings"

	"github.com/forria/sever/internal/signatures"
)

// EndpointHit is one endpoint extracted from a bundle.
type EndpointHit struct {
	Endpoint string
	InScope  bool
}

// ChunkRef is one discovered chunk file to enqueue as a bundle.
type ChunkRef struct {
	URL string
}

// bundlerPatterns pairs a bundler name with its registration pattern.
// Fingerprints are distinctive library identifiers, not bare product
// words: a substring pattern like rollup matches scrollup, so weak
// shapes stay out.
var bundlerPatterns = []struct {
	Name    string
	Pattern *regexp.Regexp
}{
	{"webpack", regexp.MustCompile(`webpackChunk|webpackJsonp`)},
	{"vite", regexp.MustCompile(`__vite__|import\.meta\.hot`)},
	{"esbuild", regexp.MustCompile(`__esbuild`)},
	{"parcel", regexp.MustCompile(`parcelRequire`)},
	{"turbopack", regexp.MustCompile(`__turbopack`)},
}

// DetectBundler names the bundler that produced a bundle, empty when
// none matches.
func DetectBundler(body []byte) string {
	text := string(body)
	for _, fingerprint := range bundlerPatterns {
		if fingerprint.Pattern.MatchString(text) {
			return fingerprint.Name
		}
	}
	return ""
}

// endpointPatterns pull string literals that look like API endpoints
// out of a bundle body; compiled once, the package convention for the
// crawl's hottest loop.
var endpointPatterns = []*regexp.Regexp{
	regexp.MustCompile(`["'](/(?:api|v[0-9]|graphql|rest|service)/[a-zA-Z0-9_\-./]{2,120})["']`),
	regexp.MustCompile(`["'](https?://[a-zA-Z0-9_.\-]+(?:\.[a-z]{2,})(?:/[a-zA-Z0-9_\-./]{0,120})?)["']`),
}

// ExtractEndpoints pulls string literals that look like API endpoints
// out of a bundle body. max caps the output; scopeCheck flags in-scope.
// The noise filter consults sets.NonEndpointHosts: documentation, CDN,
// and sandbox hosts are references, never endpoint rows. A nil set or
// nil map filters nothing.
func ExtractEndpoints(body []byte, sets *signatures.Sets, max int, scopeCheck func(string) bool) []EndpointHit {
	text := string(body)
	var hits []EndpointHit
	seen := map[string]bool{}

	for _, pattern := range endpointPatterns {
		for _, match := range pattern.FindAllStringSubmatch(text, max*2) {
			endpoint := match[1]
			if seen[endpoint] || len(hits) >= max {
				continue
			}
			if isNoiseEndpoint(endpoint, sets) {
				seen[endpoint] = true
				continue
			}
			seen[endpoint] = true
			hits = append(hits, EndpointHit{Endpoint: endpoint, InScope: scopeCheck(endpoint)})
		}
	}
	return hits
}

// isNoiseEndpoint reports whether an endpoint's host is an XML namespace
// URI or a known-noise host from the signature set (case-insensitive,
// trailing dot tolerated).
func isNoiseEndpoint(endpoint string, sets *signatures.Sets) bool {
	if sets == nil || sets.NonEndpointHosts == nil {
		return false
	}
	parsed, err := url.Parse(endpoint)
	if err != nil {
		return false
	}
	host := strings.ToLower(strings.TrimSuffix(parsed.Hostname(), "."))
	return sets.NonEndpointHosts[host]
}

// Chunk patterns: webpack chunk maps and build manifests.
var chunkFilePattern = regexp.MustCompile(`["']([a-zA-Z0-9_\-./]+\.chunk\.[a-f0-9]{8}\.(?:js|mjs))["']`)
var webpackChunkPattern = regexp.MustCompile(`(?:webpackChunk|webpackJsonp)[a-zA-Z0-9_]*\s*=\s*\[`)
var buildManifestPattern = regexp.MustCompile(`["'](_next/static/[a-zA-Z0-9_\-./]+\.(?:js|mjs))["']`)

// ExtractChunks discovers chunk file references to enqueue under the
// per-bundle cap. Chunk paths are resolved against the bundle URL
// through NormalizeURL, not string concatenation: a bare chunk name
// joined with + produces a mangled URL that fetches nothing.
func ExtractChunks(body []byte, max int, base, bundler string) []ChunkRef {
	text := string(body)
	var chunks []ChunkRef
	seen := map[string]bool{}
	add := func(path string) {
		if seen[path] || len(chunks) >= max {
			return
		}
		seen[path] = true
		resolved := NormalizeURL(path, base)
		if resolved == "" {
			return
		}
		chunks = append(chunks, ChunkRef{URL: resolved})
	}
	for _, match := range chunkFilePattern.FindAllStringSubmatch(text, max*2) {
		add(match[1])
	}
	if bundler == "webpack" && webpackChunkPattern.MatchString(text) {
		for _, match := range buildManifestPattern.FindAllStringSubmatch(text, max*2) {
			add(match[1])
		}
	}
	return chunks
}

// DepHit is one dependency inventory entry.
type DepHit struct {
	Package string
	Version string
	// Source names how the dependency was found. Only a node_modules
	// path marker carries npm package identity; a license banner names
	// a product ("jQuery Zoom") that is not an npm package.
	Source string
}

// Dep source values.
const (
	DepSourcePath   = "path"
	DepSourceBanner = "banner"
)

// depPatterns cover node_modules path markers and license banners.
// The non-greedy capture stops at the first slash, so a scoped marker
// (@scope/lib) arrives as "@scope"; the resolver then reads one
// segment past it to rebuild the two-segment npm identity.
var depPathPattern = regexp.MustCompile(`node_modules/([a-z0-9@/._\-]+?)/`)
var licenseBannerPattern = regexp.MustCompile(
	`(?i)(?:/\*!|@license)\s+([a-z][a-z0-9_.\-]+)\s+v?([0-9]+\.[0-9]+(?:\.[0-9]+)?)`)

// ExtractDeps pulls the dependency inventory from a bundle: node_modules
// path markers first, then license banners.
func ExtractDeps(body []byte, max int) []DepHit {
	text := string(body)
	var deps []DepHit
	seen := map[string]bool{}
	add := func(pkg, version, source string) {
		if pkg == "" || seen[pkg] || len(deps) >= max {
			return
		}
		seen[pkg] = true
		deps = append(deps, DepHit{Package: pkg, Version: version, Source: source})
	}
	for _, loc := range depPathPattern.FindAllStringSubmatchIndex(text, max*2) {
		capture := text[loc[2]:loc[3]]
		var pkg string
		if strings.HasPrefix(capture, "@") {
			// Scoped package identity is two segments: @scope/name.
			// The capture stops at the slash between them, so the
			// slice past it starts at the name.
			after := strings.TrimPrefix(text[loc[3]:], "/")
			pkg = capture + "/" + strings.SplitN(after, "/", 2)[0]
		} else {
			pkg = strings.Split(capture, "/")[0]
		}
		add(pkg, "", DepSourcePath)
	}
	for _, match := range licenseBannerPattern.FindAllStringSubmatch(text, max*2) {
		add(match[1], match[2], DepSourceBanner)
	}
	return deps
}

// Service worker: fetch-handler-aware parsing of sw.js bodies.
var serviceWorkerNames = []string{"sw.js", "service-worker.js", "serviceworker.js"}

// IsServiceWorkerName reports whether a path names a service worker:
// the name itself or a path segment boundary before it, so names like
// notsw.js never match the sw.js suffix.
func IsServiceWorkerName(path string) bool {
	lower := strings.ToLower(path)
	for _, name := range serviceWorkerNames {
		if lower == name || strings.HasSuffix(lower, "/"+name) {
			return true
		}
	}
	return false
}

// serviceWorkerCachePattern reads cache names out of a non-JSON
// service worker body; compiled once, the package convention.
var serviceWorkerCachePattern = regexp.MustCompile(`caches\.open\(\s*["']([^"']+)["']`)

// ExtractServiceWorkerCaches pulls cache names from a service worker,
// reported as resource-shaped leads.
func ExtractServiceWorkerCaches(body []byte) []ResourceHit {
	var caches []string
	if err := json.Unmarshal(body, &caches); err != nil {
		// Not JSON: scan for cache name strings.
		for _, match := range serviceWorkerCachePattern.FindAllStringSubmatch(string(body), 25) {
			caches = append(caches, match[1])
		}
	}
	var hits []ResourceHit
	for _, cache := range caches {
		hits = append(hits, ResourceHit{Label: "sw_cache", Value: cache})
	}
	return hits
}
