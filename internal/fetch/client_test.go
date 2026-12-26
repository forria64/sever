package fetch

import (
	"bytes"
	"context"
	"net/http"
	"strconv"
	"strings"
	"testing"
)

func TestTruncationFlagTracksBodyCap(t *testing.T) {
	server, client := testServer(t, func(w http.ResponseWriter, r *http.Request) {
		size, err := strconv.Atoi(r.URL.Query().Get("size"))
		if err != nil || size < 0 {
			size = 0
		}
		_, _ = w.Write(bytes.Repeat([]byte("x"), size))
	})
	ctx := context.Background()

	t.Run("Get exact cap", func(t *testing.T) {
		result, err := client.Get(ctx, server.URL+"/?size=64")
		if err != nil {
			t.Fatalf("Get exact cap: %v", err)
		}
		if result.Truncated || len(result.Body) != 64 {
			t.Fatalf("Get exact cap = truncated %t, len %d",
				result.Truncated, len(result.Body))
		}
	})
	t.Run("Get over cap", func(t *testing.T) {
		result, err := client.Get(ctx, server.URL+"/?size=65")
		if err != nil {
			t.Fatalf("Get over cap: %v", err)
		}
		if !result.Truncated || len(result.Body) != 64 {
			t.Fatalf("Get over cap = truncated %t, len %d",
				result.Truncated, len(result.Body))
		}
	})
	t.Run("GetWithCap exact cap", func(t *testing.T) {
		result, err := client.GetWithCap(ctx, server.URL+"/?size=10", 10)
		if err != nil {
			t.Fatalf("GetWithCap exact cap: %v", err)
		}
		if result.Truncated || len(result.Body) != 10 {
			t.Fatalf("GetWithCap exact cap = truncated %t, len %d",
				result.Truncated, len(result.Body))
		}
	})
	t.Run("GetWithCap over cap", func(t *testing.T) {
		result, err := client.GetWithCap(ctx, server.URL+"/?size=11", 10)
		if err != nil {
			t.Fatalf("GetWithCap over cap: %v", err)
		}
		if !result.Truncated || len(result.Body) != 10 {
			t.Fatalf("GetWithCap over cap = truncated %t, len %d",
				result.Truncated, len(result.Body))
		}
	})
	t.Run("GetNoFollow exact cap", func(t *testing.T) {
		result, err := client.GetNoFollow(ctx, server.URL+"/?size=64")
		if err != nil {
			t.Fatalf("GetNoFollow exact cap: %v", err)
		}
		if result.Truncated || len(result.Body) != 64 {
			t.Fatalf("GetNoFollow exact cap = truncated %t, len %d",
				result.Truncated, len(result.Body))
		}
	})
	t.Run("GetNoFollow over cap", func(t *testing.T) {
		result, err := client.GetNoFollow(ctx, server.URL+"/?size=65")
		if err != nil {
			t.Fatalf("GetNoFollow over cap: %v", err)
		}
		if !result.Truncated || len(result.Body) != 64 {
			t.Fatalf("GetNoFollow over cap = truncated %t, len %d",
				result.Truncated, len(result.Body))
		}
	})
}

// TestGetWithCapHeadersForwardsExtraAndKeepsClientHeaders pins the
// render-bridge header replay: an extra Cookie reaches the server while
// the client User-Agent and Accept stay authoritative.
func TestGetWithCapHeadersForwardsExtraAndKeepsClientHeaders(t *testing.T) {
	var gotCookie, gotAgent, gotAccept string
	server, client := testServer(t, func(w http.ResponseWriter, r *http.Request) {
		gotCookie = r.Header.Get("Cookie")
		gotAgent = r.Header.Get("User-Agent")
		gotAccept = r.Header.Get("Accept")
		_, _ = w.Write([]byte("ok"))
	})
	headers := http.Header{}
	headers.Set("Cookie", "session=abc")
	headers.Set("User-Agent", "untrusted")
	headers.Set("Accept", "text/html")
	result, err := client.GetWithCapHeaders(context.Background(), server.URL, 64, headers)
	if err != nil {
		t.Fatalf("GetWithCapHeaders: %v", err)
	}
	if string(result.Body) != "ok" {
		t.Fatalf("body = %q, want ok", result.Body)
	}
	if gotCookie != "session=abc" {
		t.Fatalf("cookie = %q, want session=abc", gotCookie)
	}
	if gotAgent != "sever-test" || gotAccept != "*/*" {
		t.Fatalf("client headers overwritten: agent=%q accept=%q", gotAgent, gotAccept)
	}
}

// TestGetWithCapHeadersRedirectRotatesCookieWithoutDuplicates pins the
// redirect cookie bridge: a response cookie overrides the replayed
// browser value by name and never arrives as a duplicate header.
func TestGetWithCapHeadersRedirectRotatesCookieWithoutDuplicates(t *testing.T) {
	finalCookies := make(chan string, 1)
	server, client := testServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/start" {
			http.SetCookie(w, &http.Cookie{Name: "session", Value: "fresh", Path: "/"})
			http.Redirect(w, r, "/final", http.StatusFound)
			return
		}
		finalCookies <- r.Header.Get("Cookie")
		_, _ = w.Write([]byte("ok"))
	})
	headers := http.Header{}
	headers.Set("Cookie", "session=stale; theme=dark")
	result, err := client.GetWithCapHeadersRedirect(
		context.Background(), server.URL+"/start", 64, headers)
	if err != nil {
		t.Fatalf("GetWithCapHeadersRedirect: %v", err)
	}
	got := <-finalCookies
	if got != "session=fresh; theme=dark" {
		t.Fatalf("terminal cookie header = %q, want session=fresh; theme=dark", got)
	}
	if strings.Count(got, "session=") != 1 {
		t.Fatalf("rotated cookie duplicated: %q", got)
	}
	if len(result.SetCookies) != 1 || result.SetCookies[0].Name != "session" {
		t.Fatalf("redirect Set-Cookie not collected: %+v", result.SetCookies)
	}
}
