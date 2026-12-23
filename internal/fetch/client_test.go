package fetch

import (
	"bytes"
	"context"
	"net/http"
	"strconv"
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
