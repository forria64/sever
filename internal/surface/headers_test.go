package surface

import (
	"net/http"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/forria64/sever/internal/store"
)

func TestHeaderLinesSortedLowercase(t *testing.T) {
	headers := http.Header{}
	headers.Add("X-Test", "B")
	headers.Add("Accept", "text/html")
	lines := HeaderLines(headers, 10)
	if len(lines) != 2 || lines[0] != "accept: text/html" || lines[1] != "x-test: B" {
		t.Fatalf("lines = %v", lines)
	}
}

func TestExtractPageHeadersExcludesSetCookieAndTruncates(t *testing.T) {
	headers := http.Header{}
	headers.Set("Set-Cookie", "sid=secret; HttpOnly")
	headers.Set("X-Long", strings.Repeat("a", 20))
	rows := ExtractPageHeaders("https://example.com/", "example.com", headers, 10, 5)
	if len(rows) != 1 || rows[0].Name != "x-long" || len(rows[0].Value) != 5 {
		t.Fatalf("rows = %+v", rows)
	}
}

func TestExtractPageHeadersJoinsMultiValueAndCapsCount(t *testing.T) {
	headers := http.Header{}
	headers.Add("Vary", "Accept-Encoding")
	headers.Add("Vary", "User-Agent")
	headers.Add("X-A", "1")
	headers.Add("X-B", "2")
	rows := ExtractPageHeaders("https://example.com/", "example.com", headers, 2, 100)
	if len(rows) != 2 {
		t.Fatalf("rows = %+v, want the cap of 2", rows)
	}
	if rows[0].Name != "vary" || rows[0].Value != "Accept-Encoding, User-Agent" {
		t.Fatalf("multi-value header wrong: %+v", rows[0])
	}
}

func TestExtractPageHeadersTruncationStaysValidUTF8(t *testing.T) {
	headers := http.Header{}
	headers.Set("X-Multi", "\u00e9\u00e9\u00e9")
	rows := ExtractPageHeaders("https://example.com/", "example.com", headers, 10, 4)
	if len(rows) != 1 || !utf8.ValidString(rows[0].Value) {
		t.Fatalf("truncated value invalid: %+v", rows)
	}
}

func TestExtractCookiesStoresAttributesOnly(t *testing.T) {
	headers := http.Header{}
	headers.Add("Set-Cookie", "sid=supersecret; Path=/; HttpOnly; Secure; SameSite=Lax")
	headers.Add("Set-Cookie", ";;")
	cookies := ExtractCookies("https://example.com/", "example.com", headers, 10)
	if len(cookies) != 1 {
		t.Fatalf("cookies = %+v, want one parsed cookie", cookies)
	}
	cookie := cookies[0]
	if cookie.Name != "sid" || !cookie.HTTPOnly || !cookie.Secure || cookie.SameSite != "Lax" {
		t.Fatalf("cookie attributes wrong: %+v", cookie)
	}
	if strings.Contains(formatCookieForTest(cookie), "supersecret") {
		t.Fatal("cookie value leaked")
	}
}

func formatCookieForTest(cookie store.PageCookie) string {
	return cookie.URL + " " + cookie.Hostname + " " + cookie.Name + " " +
		cookie.SameSite + " " + cookie.Path + " " + cookie.Domain
}

func TestSecurityAndCookieIssues(t *testing.T) {
	headers := http.Header{}
	headers.Set("Content-Security-Policy", "default-src 'self'")
	missing := SecurityHeaderIssues(headers)
	if len(missing) == 0 {
		t.Fatal("missing security headers not reported")
	}
	found := false
	for _, name := range missing {
		if name == "strict-transport-security" {
			found = true
		}
		if name == "content-security-policy" {
			t.Fatalf("present header reported missing: %v", missing)
		}
	}
	if !found {
		t.Fatalf("missing HSTS not reported: %v", missing)
	}
}
