package fetch

import (
	"fmt"
	"strings"
)

// ValidateHeaders enforces RFC 7230 field names and field content and
// rejects case-insensitive duplicate names and client-reserved request
// headers. Names and values are checked before any header is stored or
// attached to a request.
func ValidateHeaders(headers []Header) error {
	for i, header := range headers {
		if err := validateHeaderName(header.Name); err != nil {
			return fmt.Errorf("headers[%d].name: %w", i, err)
		}
		if isReservedHeaderName(header.Name) {
			return fmt.Errorf("headers[%d].name %q is reserved by the HTTP client", i, header.Name)
		}
		if err := validateHeaderValue(header.Value); err != nil {
			return fmt.Errorf("headers[%d].value: %w", i, err)
		}
		for j := 0; j < i; j++ {
			if strings.EqualFold(headers[j].Name, header.Name) {
				return fmt.Errorf(
					"headers[%d].name %q repeats headers[%d] (field names are case-insensitive)",
					i, header.Name, j)
			}
		}
	}
	return nil
}

func isReservedHeaderName(name string) bool {
	switch strings.ToLower(name) {
	case "host", "user-agent", "accept", "cookie",
		"content-length", "transfer-encoding", "connection":
		return true
	}
	return false
}

func validateHeaderName(name string) error {
	if name == "" {
		return fmt.Errorf("must not be empty")
	}
	for i, r := range name {
		if isRFC7230TokenChar(r) {
			continue
		}
		return fmt.Errorf(
			"byte %d (%q) is not a header field name token (RFC 7230)", i, r)
	}
	return nil
}

func validateHeaderValue(value string) error {
	for i, r := range value {
		if r == '\t' || (r >= 0x20 && r <= 0x7e) {
			continue
		}
		return fmt.Errorf(
			"byte %d (%q) is not field content (printable ASCII, space, or tab)", i, r)
	}
	return nil
}

func isRFC7230TokenChar(r rune) bool {
	switch {
	case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		return true
	}
	return strings.ContainsRune("!#$%&'*+-.^_`|~", r)
}
