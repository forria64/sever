// Package surface runs the active stage: paced crawling, HTML harvest,
// bundle mining (chunk graph, routes, dependencies, source maps,
// secrets, tech fingerprints, custom fields), doc-path probing, and the
// pulse liveness checks. Everything is gate-filtered before entry.
package surface

import (
	"net/url"
	"strings"

	"golang.org/x/net/publicsuffix"

	"github.com/forria/sever/internal/fetch"
)

// SameHost reports whether the URL belongs to the given host (any port,
// hostname equality case-insensitive).
func SameHost(rawURL, host string) bool {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	return strings.EqualFold(parsed.Hostname(), host)
}

// ApexDomain promotes any subdomain to its registrable apex via the
// public suffix list.
func ApexDomain(host string) (string, error) {
	return publicsuffix.EffectiveTLDPlusOne(host)
}

// InScope reports whether an endpoint URL belongs to the target apex:
// the in_scope flag the light tier and crawl queues rely on.
func InScope(endpoint, apex string) bool {
	parsed, err := url.Parse(endpoint)
	if err != nil || parsed.Hostname() == "" {
		return false
	}
	target, err := ApexDomain(parsed.Hostname())
	if err != nil {
		return false
	}
	return strings.EqualFold(target, apex)
}

// NormalizeURL collapses relative references against a base URL and
// strips fragments.
func NormalizeURL(raw, base string) string {
	if raw == "" {
		return ""
	}
	baseParsed, err := url.Parse(base)
	if err != nil {
		return ""
	}
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.HasPrefix(raw, "#") ||
		strings.HasPrefix(raw, "javascript:") || strings.HasPrefix(raw, "mailto:") ||
		strings.HasPrefix(raw, "tel:") || strings.HasPrefix(raw, "data:") {
		return ""
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	resolved := baseParsed.ResolveReference(parsed)
	if resolved.Scheme != "http" && resolved.Scheme != "https" {
		return ""
	}
	resolved.Fragment = ""
	return resolved.String()
}

// URLHost returns the host of a raw URL, best effort.
func URLHost(raw string) string {
	parsed, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return parsed.Hostname()
}

// URLPath returns the path of a raw URL, best effort.
func URLPath(raw string) string {
	parsed, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return parsed.Path
}

// CrossHostRedirectTarget extracts the redirect target from a
// cross-host redirect error string the fetch layer produced
// ("fetching <url>: cross-host redirect: <from> -> <to>"). The
// structured fact lets triage read redirect posture without parsing
// error text. ok is false for anything else.
func CrossHostRedirectTarget(errorText string) (target string, ok bool) {
	marker := fetch.ErrCrossHostRedirect.Error() + ": "
	idx := strings.Index(errorText, marker)
	if idx < 0 {
		return "", false
	}
	rest := errorText[idx+len(marker):]
	_, target, found := strings.Cut(rest, " -> ")
	if !found || target == "" {
		return "", false
	}
	return target, true
}

// IsDocLike reports whether a path looks like a document download
// rather than a page: extensions that SPA-aware classification probes.
var docExtensions = map[string]string{
	".pdf": "pdf", ".doc": "doc", ".docx": "doc", ".xls": "xls",
	".xlsx": "xls", ".ppt": "ppt", ".pptx": "ppt", ".zip": "archive",
	".rar": "archive", ".7z": "archive", ".tar": "archive",
	".gz": "archive", ".csv": "data", ".sql": "data", ".bak": "backup",
	".json": "data", ".xml": "data", ".yml": "data", ".yaml": "data",
	".env": "config", ".ini": "config", ".conf": "config",
	".log": "log", ".txt": "text", ".md": "text",
}

// DocPathClass returns the doc type for a path, or empty.
func DocPathClass(path string) string {
	lower := strings.ToLower(path)
	if idx := strings.LastIndex(lower, "."); idx >= 0 {
		ext := lower[idx:]
		if last := strings.IndexByte(ext, '?'); last >= 0 {
			ext = ext[:last]
		}
		return docExtensions[ext]
	}
	return ""
}

// docTypeByMediaType maps response media types to the doc type
// vocabulary so classification follows the payload, not the URL.
var docTypeByMediaType = map[string]string{
	"application/pdf":    "pdf",
	"application/msword": "doc",
	"application/vnd.openxmlformats-officedocument.wordprocessingml.document": "doc",
	"application/vnd.ms-excel": "xls",
	"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet":         "xls",
	"application/vnd.ms-powerpoint":                                             "ppt",
	"application/vnd.openxmlformats-officedocument.presentationml.presentation": "ppt",
	"application/zip":              "archive",
	"application/x-rar-compressed": "archive",
	"application/x-7z-compressed":  "archive",
	"application/gzip":             "archive",
	"application/x-tar":            "archive",
	"text/csv":                     "data",
	"application/sql":              "data",
	"application/json":             "data",
	"application/xml":              "data",
	"text/xml":                     "data",
	"application/x-yaml":           "data",
	"text/yaml":                    "data",
	"text/plain":                   "text",
	"text/markdown":                "text",
	"application/x-httpd-php":      "config",
}

// DocTypeFromContentType maps a response media type to the doc type
// vocabulary, empty when the type is unknown.
func DocTypeFromContentType(mediaType string) string {
	return docTypeByMediaType[strings.ToLower(strings.TrimSpace(mediaType))]
}
