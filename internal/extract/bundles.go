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

// ExtractEndpointsCounted pulls endpoint hits and reports how many unique
// endpoints were skipped by the cap. A non-positive max disables the
// extractor: no hits and zero skipped.
func ExtractEndpointsCounted(
	body []byte, sets *signatures.Sets, max int, scopeCheck func(string) bool,
) ([]EndpointHit, int) {
	if sets == nil || len(sets.EndpointPatterns) == 0 || max <= 0 {
		return nil, 0
	}
	text := string(body)
	var hits []EndpointHit
	seen := map[string]bool{}
	skipped := 0

	for _, entry := range sets.EndpointPatterns {
		if entry.Pattern == nil {
			continue
		}
		if skipped >= countedSkipWindow {
			break
		}
		if entry.Gate != "" && !strings.Contains(text, entry.Gate) {
			continue
		}
		forEachMatch(entry.Pattern, text, func(loc []int) bool {
			if len(loc) < 4 || loc[2] < 0 || loc[3] < 0 {
				return true
			}
			endpoint := text[loc[2]:loc[3]]
			if seen[endpoint] {
				return true
			}
			seen[endpoint] = true
			if strings.HasPrefix(endpoint, "//") {
				// Protocol-relative URL: a host reference, not a
				// path-shaped endpoint on this bundle's host.
				return true
			}
			if isNoiseEndpoint(endpoint, sets) {
				return true
			}
			if len(hits) >= max {
				skipped++
				return skipped < countedSkipWindow
			}
			hits = append(hits, EndpointHit{Endpoint: endpoint, InScope: scopeCheck(endpoint)})
			return true
		})
	}
	return hits, skipped
}

// ExtractEndpoints pulls string literals that look like API endpoints
// out of a bundle body through the signature endpoint patterns. max
// caps the output; scopeCheck flags in-scope. The noise filter consults
// sets.NonEndpointHosts: documentation, CDN, and sandbox hosts are
// references, never endpoint rows. A nil set or nil map filters nothing.
func ExtractEndpoints(body []byte, sets *signatures.Sets, max int, scopeCheck func(string) bool) []EndpointHit {
	hits, _ := ExtractEndpointsCounted(body, sets, max, scopeCheck)
	return hits
}

// ExtractAuthHeaderHintsCounted pulls auth header names and reports how
// many unique names were skipped by the cap. A non-positive max disables
// the extractor: no names and zero skipped.
func ExtractAuthHeaderHintsCounted(body []byte, sets *signatures.Sets, max int) ([]string, int) {
	if sets == nil || len(sets.AuthHeaderHints) == 0 || max <= 0 {
		return nil, 0
	}
	text := string(body)
	var names []string
	seen := map[string]bool{}
	skipped := 0
	for _, entry := range sets.AuthHeaderHints {
		if entry.Pattern == nil {
			continue
		}
		if skipped >= countedSkipWindow {
			break
		}
		if entry.Gate != "" && !strings.Contains(text, entry.Gate) {
			continue
		}
		forEachMatch(entry.Pattern, text, func(loc []int) bool {
			if len(loc) < 4 || loc[2] < 0 || loc[3] < 0 {
				return true
			}
			name := strings.ToLower(strings.TrimSpace(text[loc[2]:loc[3]]))
			if name == "" || seen[name] {
				return true
			}
			seen[name] = true
			if len(names) >= max {
				skipped++
				return skipped < countedSkipWindow
			}
			names = append(names, name)
			return true
		})
	}
	return names, skipped
}

// ExtractAuthHeaderHints pulls custom auth-related header names from a
// bundle body through the signature auth header hints.
func ExtractAuthHeaderHints(body []byte, sets *signatures.Sets, max int) []string {
	names, _ := ExtractAuthHeaderHintsCounted(body, sets, max)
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

// ExtractDepsCounted pulls the dependency inventory and reports how many
// unique packages were skipped by the cap. A non-positive max disables
// the extractor: no hits and zero skipped.
func ExtractDepsCounted(body []byte, max int) ([]DepHit, int) {
	if max <= 0 {
		return nil, 0
	}
	text := string(body)
	var deps []DepHit
	seen := map[string]bool{}
	skipped := 0
	add := func(pkg, version, source string) bool {
		if pkg == "" || seen[pkg] {
			return true
		}
		seen[pkg] = true
		if len(deps) >= max {
			skipped++
			return skipped < countedSkipWindow
		}
		deps = append(deps, DepHit{Package: pkg, Version: version, Source: source})
		return true
	}
	forEachMatch(depPathPattern, text, func(loc []int) bool {
		if len(loc) < 4 || loc[2] < 0 || loc[3] < 0 {
			return true
		}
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
		return add(pkg, "", DepSourcePath)
	})
	if skipped < countedSkipWindow {
		forEachMatch(licenseBannerPattern, text, func(loc []int) bool {
			if len(loc) < 6 || loc[2] < 0 || loc[3] < 0 || loc[4] < 0 || loc[5] < 0 {
				return true
			}
			return add(text[loc[2]:loc[3]], text[loc[4]:loc[5]], DepSourceBanner)
		})
	}
	return deps, skipped
}

// ExtractDeps pulls the dependency inventory from a bundle: node_modules
// path markers first, then license banners.
func ExtractDeps(body []byte, max int) []DepHit {
	deps, _ := ExtractDepsCounted(body, max)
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
