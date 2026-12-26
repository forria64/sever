package surface

import (
	"net/http"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/forria64/sever/internal/store"
)

// HeaderLines renders headers as sorted lowercase "name: value" lines.
func HeaderLines(headers http.Header, max int) []string {
	if len(headers) == 0 {
		return nil
	}
	names := make([]string, 0, len(headers))
	for name := range headers {
		names = append(names, name)
	}
	sort.Strings(names)
	var lines []string
	for _, name := range names {
		if max > 0 && len(lines) >= max {
			break
		}
		for _, value := range headers.Values(name) {
			lines = append(lines, strings.ToLower(name)+": "+value)
			if max > 0 && len(lines) >= max {
				break
			}
		}
	}
	return lines
}

// ExtractPageHeaders returns capped header rows excluding Set-Cookie.
func ExtractPageHeaders(
	pageURL, hostname string, headers http.Header, maxHeaders, maxValueBytes int,
) []store.PageHeader {
	if len(headers) == 0 {
		return nil
	}
	names := make([]string, 0, len(headers))
	for name := range headers {
		if strings.EqualFold(name, "Set-Cookie") {
			continue
		}
		names = append(names, name)
	}
	sort.Strings(names)
	var out []store.PageHeader
	for _, name := range names {
		if maxHeaders > 0 && len(out) >= maxHeaders {
			break
		}
		value := strings.Join(headers.Values(name), ", ")
		if maxValueBytes > 0 && len(value) > maxValueBytes {
			value = truncateUTF8(value, maxValueBytes)
		}
		out = append(out, store.PageHeader{
			URL: pageURL, Hostname: hostname,
			Name: strings.ToLower(name), Value: value,
		})
	}
	return out
}

// truncateUTF8 cuts s to at most max bytes without splitting a rune:
// a mid-rune cut would store an invalid string in SQLite.
func truncateUTF8(s string, max int) string {
	for len(s) > max || (len(s) > 0 && !utf8.ValidString(s)) {
		s = s[:len(s)-1]
	}
	return s
}

// ExtractCookies parses Set-Cookie attributes; cookie values are never returned.
func ExtractCookies(
	pageURL, hostname string, headers http.Header, maxCookies int,
) []store.PageCookie {
	lines := headers.Values("Set-Cookie")
	if len(lines) == 0 {
		return nil
	}
	var out []store.PageCookie
	for _, line := range lines {
		if maxCookies > 0 && len(out) >= maxCookies {
			break
		}
		cookie, err := http.ParseSetCookie(line)
		if err != nil || cookie.Name == "" {
			continue
		}
		out = append(out, store.PageCookie{
			URL: pageURL, Hostname: hostname, Name: cookie.Name,
			HTTPOnly: cookie.HttpOnly, Secure: cookie.Secure,
			SameSite: sameSiteString(cookie.SameSite),
			Path:     cookie.Path, Domain: cookie.Domain, MaxAge: cookie.MaxAge,
		})
	}
	return out
}

func sameSiteString(mode http.SameSite) string {
	switch mode {
	case http.SameSiteStrictMode:
		return "Strict"
	case http.SameSiteLaxMode:
		return "Lax"
	case http.SameSiteNoneMode:
		return "None"
	default:
		return ""
	}
}

var securityHeaders = []string{
	"content-security-policy",
	"strict-transport-security",
	"x-frame-options",
	"x-content-type-options",
	"referrer-policy",
	"permissions-policy",
}

// SecurityHeaderIssues lists missing standard security headers.
func SecurityHeaderIssues(headers http.Header) []string {
	var missing []string
	for _, name := range securityHeaders {
		if strings.TrimSpace(headers.Get(name)) == "" {
			missing = append(missing, name)
		}
	}
	return missing
}

// CookieIssues lists cookies missing HttpOnly, Secure, or SameSite.
func CookieIssues(cookies []store.PageCookie) []string {
	var issues []string
	for _, cookie := range cookies {
		var flags []string
		if !cookie.HTTPOnly {
			flags = append(flags, "no-httponly")
		}
		if !cookie.Secure {
			flags = append(flags, "no-secure")
		}
		if cookie.SameSite == "" {
			flags = append(flags, "no-samesite")
		}
		if len(flags) > 0 {
			issues = append(issues, cookie.Name+":"+strings.Join(flags, ","))
		}
	}
	return issues
}
