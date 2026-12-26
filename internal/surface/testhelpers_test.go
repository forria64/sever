package surface

import (
	"regexp"

	"github.com/forria64/sever/internal/signatures"
)

func testRouteParsers() []signatures.RouteParser {
	return []signatures.RouteParser{
		{Name: "ember", Priority: 10, Style: signatures.ParamStyleName,
			Gate:    regexp.MustCompile(`@ember/|Ember\.`),
			Pattern: regexp.MustCompile(`\.route\(\s*["']([a-zA-Z0-9_\-./]+)["']`)},
		{Name: "react-router", Priority: 20, Style: signatures.ParamStyleColon,
			Pattern: regexp.MustCompile(`path:\s*["']([^"']*(?:\*|:[a-zA-Z_][a-zA-Z0-9_]*)[^"']*)["']`)},
		{Name: "angular", Priority: 30, Style: signatures.ParamStyleColon,
			Gate:    regexp.MustCompile(`@angular|ngModule`),
			Pattern: regexp.MustCompile(`path:\s*["']([^"']*(?::[a-zA-Z_][a-zA-Z0-9_]*|\*\*)?)["']`)},
		{Name: "vue-router", Priority: 40, Style: signatures.ParamStyleColon,
			Gate:    regexp.MustCompile(`createRouter|vue-router`),
			Pattern: regexp.MustCompile(`path:\s*["']([^"']*(?::[a-zA-Z_][a-zA-Z0-9_]*|\([^)]+\)[^"']*)?)["']`)},
		{Name: "nuxt", Priority: 50, Style: signatures.ParamStyleNone,
			Gate:    regexp.MustCompile(`__NUXT__`),
			Pattern: regexp.MustCompile(`["'](/_nuxt/routes/[a-zA-Z0-9_\-./]+)["']`)},
		{Name: "sveltekit", Priority: 60, Style: signatures.ParamStyleBracket,
			Gate: regexp.MustCompile(`__sveltekit|\.svelte-kit`),
			Pattern: regexp.MustCompile(
				`["'](/[a-zA-Z0-9_\-.\/\[\]]*(?:\[{1,2}[a-zA-Z_][a-zA-Z0-9_]*\]{1,2}` +
					`|\[\.\.\.[a-zA-Z_][a-zA-Z0-9_]*\])[a-zA-Z0-9_\-.\/\[\]]*)["']`)},
		{Name: "tanstack-router", Priority: 70, Style: signatures.ParamStyleDollar,
			Gate:    regexp.MustCompile(`@tanstack/router|createFileRoute`),
			Pattern: regexp.MustCompile(`["'](/[a-zA-Z0-9_\-.$/]*\$[a-zA-Z_][a-zA-Z0-9_]*[a-zA-Z0-9_\-.$/]*)["']`)},
		{Name: "solid-router", Priority: 80, Style: signatures.ParamStyleColon,
			Gate:    regexp.MustCompile(`@solidjs/router`),
			Pattern: regexp.MustCompile(`path[=:]\s*["']([^"']*:[a-zA-Z_][a-zA-Z0-9_]*[^"']*)["']`)},
	}
}

func testRouteSets() *signatures.Sets {
	return &signatures.Sets{RouteParsers: testRouteParsers()}
}
