// Package extract holds the stateless mining transforms over fetched
// HTML, headers, and JavaScript bodies: bundles, source maps, routes,
// parameters, forms, IDs, secrets, sinks, tech labels, version
// evidence, and denial classification.
package extract

import (
	"encoding/json"
	"net/url"
	"regexp"
	"strings"

	"github.com/forria64/sever/internal/signatures"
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

// DetectBundler names the bundler that produced a bundle through the
// signature bundler fingerprints, empty when none matches. A nil set
// detects nothing.
func DetectBundler(body []byte, sets *signatures.Sets) string {
	if sets == nil {
		return ""
	}
	text := string(body)
	for _, fingerprint := range sets.Bundlers {
		if fingerprint.Pattern != nil && fingerprint.Pattern.MatchString(text) {
			return fingerprint.Name
		}
	}
	return ""
}

// ExtractEndpoints pulls string literals that look like API endpoints
// out of a bundle body through the signature endpoint patterns. max
// caps the output; scopeCheck flags in-scope. The noise filter consults
// sets.NonEndpointHosts: documentation, CDN, and sandbox hosts are
// references, never endpoint rows. A nil set or nil map filters nothing.
func ExtractEndpoints(body []byte, sets *signatures.Sets, max int, scopeCheck func(string) bool) []EndpointHit {
	if sets == nil || len(sets.EndpointPatterns) == 0 {
		return nil
	}
	text := string(body)
	var hits []EndpointHit
	seen := map[string]bool{}

	for _, entry := range sets.EndpointPatterns {
		if entry.Pattern == nil {
			continue
		}
		if entry.Gate != "" && !strings.Contains(text, entry.Gate) {
			continue
		}
		for _, match := range entry.Pattern.FindAllStringSubmatch(text, max*2) {
			if len(match) < 2 {
				continue
			}
			endpoint := match[1]
			if seen[endpoint] || len(hits) >= max {
				continue
			}
			if strings.HasPrefix(endpoint, "//") {
				// Protocol-relative URL: a host reference, not a
				// path-shaped endpoint on this bundle's host.
				seen[endpoint] = true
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

// ExtractAuthHeaderHints pulls custom auth-related header names from a
// bundle body through the signature auth header hints.
func ExtractAuthHeaderHints(body []byte, sets *signatures.Sets, max int) []string {
	if sets == nil || len(sets.AuthHeaderHints) == 0 {
		return nil
	}
	text := string(body)
	var names []string
	seen := map[string]bool{}
	for _, entry := range sets.AuthHeaderHints {
		if entry.Pattern == nil {
			continue
		}
		if entry.Gate != "" && !strings.Contains(text, entry.Gate) {
			continue
		}
		for _, match := range entry.Pattern.FindAllStringSubmatch(text, max*2) {
			if len(match) < 2 {
				continue
			}
			name := strings.ToLower(strings.TrimSpace(match[1]))
			if name == "" || seen[name] || len(names) >= max {
				continue
			}
			seen[name] = true
			names = append(names, name)
		}
	}
	return names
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
