package surface

import (
	"net/url"
	"sort"
	"strings"
)

// Param locations stored in the params table.
const (
	ParamLocationQuery  = "query"
	ParamLocationPath   = "path"
	ParamLocationForm   = "form"
	ParamLocationHeader = "header"
	ParamLocationCookie = "cookie"
	ParamLocationBody   = "body"
)

// ParamHit is one observed parameter name and location.
type ParamHit struct {
	Name     string
	Location string
}

// ExtractURLParams returns query parameter names from a URL.
func ExtractURLParams(rawURL string) []ParamHit {
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.RawQuery == "" {
		return nil
	}
	var hits []ParamHit
	seen := map[string]bool{}
	query := parsed.Query()
	keys := make([]string, 0, len(query))
	for key := range query {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		if key == "" || seen[key] {
			continue
		}
		seen[key] = true
		hits = append(hits, ParamHit{Name: key, Location: ParamLocationQuery})
	}
	return hits
}

// ExtractPathParams returns parameter names from colon, brace, or
// asterisk path markers and route parameter lists.
func ExtractPathParams(path string) []string {
	var names []string
	seen := map[string]bool{}
	add := func(name string) {
		name = strings.TrimSpace(name)
		if name == "" || seen[name] {
			return
		}
		seen[name] = true
		names = append(names, name)
	}
	for _, part := range strings.FieldsFunc(path, func(r rune) bool {
		return r == ',' || r == '/'
	}) {
		part = strings.TrimSpace(part)
		switch {
		case strings.HasPrefix(part, ":") && len(part) > 1:
			add(part[1:])
		case strings.HasPrefix(part, "*") && len(part) > 1:
			add(strings.TrimLeft(part, "*"))
		case strings.HasPrefix(part, "{") && strings.HasSuffix(part, "}") && len(part) > 2:
			add(part[1 : len(part)-1])
		}
	}
	return names
}
