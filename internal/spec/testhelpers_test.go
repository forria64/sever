package spec

import (
	"regexp"

	"github.com/forria64/sever/internal/signatures"
)

func testEndpointPatterns() []signatures.EndpointPattern {
	return []signatures.EndpointPattern{
		{
			Name: "api-path",
			Pattern: regexp.MustCompile(
				`["'](/(?:api|v[0-9]|graphql|rest|service)/[a-zA-Z0-9_\-./]{2,120})["']`),
		},
		{
			Name: "absolute-url",
			Pattern: regexp.MustCompile(
				`["'](https?://[a-zA-Z0-9_.\-]+(?:\.[a-z]{2,})(?:/[a-zA-Z0-9_\-./]{0,120})?)["']`),
		},
	}
}
