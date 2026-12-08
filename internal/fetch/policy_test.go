package fetch

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func testServer(t *testing.T, handler http.HandlerFunc) (*httptest.Server, *Client) {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	client := New(Config{
		UserAgent:       "sever-test",
		Timeout:         5 * time.Second,
		MaxBodyBytes:    64,
		MaxRedirectHops: 5,
	})
	return server, client
}

func TestSameHostRedirectFollowed(t *testing.T) {
	var hits int
	server, client := testServer(t, func(w http.ResponseWriter, r *http.Request) {
		hits++
		if r.URL.Path == "/start" {
			http.Redirect(w, r, "/next", http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("landing"))
	})
	result, err := client.Get(context.Background(), server.URL+"/start")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if result.StatusCode != 200 || hits != 2 {
		t.Fatalf("same-host redirect not followed: %+v hits=%d", result, hits)
	}
	if !strings.HasSuffix(result.FinalURL, "/next") {
		t.Fatalf("final url wrong: %q", result.FinalURL)
	}
}

func TestCrossHostRedirectNotFollowed(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
	t.Cleanup(target.Close)

	server, client := testServer(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusFound)
	})
	_, err := client.Get(context.Background(), server.URL+"/")
	if err == nil {
		t.Fatal("cross-host redirect must error")
	}
	if !errors.Is(err, ErrCrossHostRedirect) {
		t.Fatalf("wrong error: %v", err)
	}
}

func TestSelfRedirectSurfacesSentinel(t *testing.T) {
	server, client := testServer(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/loop", http.StatusFound)
	})
	_, err := client.Get(context.Background(), server.URL+"/loop")
	if err == nil {
		t.Fatal("self redirect must error")
	}
	if !errors.Is(err, ErrSelfRedirect) {
		t.Fatalf("wrong error: %v", err)
	}
}

func TestBodyCapTruncates(t *testing.T) {
	server, client := testServer(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(make([]byte, 200))
	})
	result, err := client.Get(context.Background(), server.URL+"/big")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if len(result.Body) != 64 {
		t.Fatalf("cap not applied: len=%d", len(result.Body))
	}
}

func TestGetNoFollowRecordsLocation(t *testing.T) {
	server, client := testServer(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/elsewhere", http.StatusFound)
	})
	result, err := client.GetNoFollow(context.Background(), server.URL+"/hop")
	if err != nil {
		t.Fatalf("GetNoFollow: %v", err)
	}
	if result.StatusCode != 302 || result.RedirectedTo != "/elsewhere" {
		t.Fatalf("redirect not recorded: %+v", result)
	}
}

func TestContentTyping(t *testing.T) {
	if !IsHTML("text/html; charset=utf-8") {
		t.Fatal("text/html must be html")
	}
	if !IsHTML("application/xhtml+xml") {
		t.Fatal("xhtml must be html")
	}
	if IsHTML("application/json") {
		t.Fatal("json must not be html")
	}
}

func TestRedirectHopsCapped(t *testing.T) {
	var hits int
	server, client := testServer(t, func(w http.ResponseWriter, r *http.Request) {
		hits++
		http.Redirect(w, r, "/hop", http.StatusFound)
	})
	_, err := client.Get(context.Background(), server.URL+"/hop")
	if err == nil {
		t.Fatal("hop cap must trip")
	}
	if !errors.Is(err, ErrSelfRedirect) {
		t.Fatalf("hop cap must surface the self-redirect sentinel: %v", err)
	}
}

// TestSameHostSchemeDowngradeRefused pins the redirect policy's scheme
// check: an https-to-http redirect on the same host is a downgrade and
// is recorded, never followed. The policy function runs directly with
// synthetic URLs because a test server cannot serve https.
func TestSameHostSchemeDowngradeRefused(t *testing.T) {
	req, err := http.NewRequest(http.MethodGet, "http://example.com/next", nil)
	if err != nil {
		t.Fatal(err)
	}
	via := []*http.Request{
		{Method: http.MethodGet, URL: func() *url.URL {
			u, _ := url.Parse("https://example.com/start")
			return u
		}()},
	}
	err = redirectPolicy(req, via, 5)
	if err == nil {
		t.Fatal("https-to-http same-host downgrade must not be followed")
	}
	if !errors.Is(err, ErrCrossHostRedirect) {
		t.Fatalf("downgrade must surface the cross-host sentinel: %v", err)
	}
	// The same scheme on both sides still follows.
	req.URL, _ = url.Parse("https://example.com/next")
	if err := redirectPolicy(req, via, 5); err != nil {
		t.Fatalf("same-host same-scheme redirect must follow: %v", err)
	}
}
