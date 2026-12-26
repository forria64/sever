package surface

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/forria64/sever/internal/fetch"
)

func pulseClient(t *testing.T, handler http.HandlerFunc) (*PulseChecker, string) {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	client := fetch.New(fetch.Config{
		UserAgent:       "sever-test",
		Timeout:         5 * time.Second,
		MaxBodyBytes:    1024,
		MaxRedirectHops: 5,
	})
	return &PulseChecker{
		Client:  client,
		Limiter: &throttleFake{},
		Workers: 4,
		Logger:  slog.Default(),
	}, server.URL
}

type throttleFake struct{}

func (t *throttleFake) Wait(_ context.Context) error { return nil }

func TestPulseClassifications(t *testing.T) {
	cases := []struct {
		name    string
		handler http.HandlerFunc
		want    string
	}{
		{"alive", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true}`))
		}, ClassificationAlive},
		{"redirect", func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "/elsewhere", http.StatusFound)
		}, ClassificationRedirect},
		{"dead", func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, "gone", http.StatusNotFound)
		}, ClassificationDead},
		{"other", func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, "boom", http.StatusInternalServerError)
		}, ClassificationOther},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			checker, base := pulseClient(t, tc.handler)
			results, err := checker.Run(context.Background(), []string{base + "/" + tc.name})
			if err != nil {
				t.Fatalf("Run: %v", err)
			}
			if len(results) != 1 || results[0].Classification != tc.want {
				t.Fatalf("classification wrong: %+v", results)
			}
		})
	}
}

func TestPulseShellFallback(t *testing.T) {
	handler := func(w http.ResponseWriter, r *http.Request) {
		// SPA shell answers an extension-bearing URL with HTML.
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html><body>shell</body></html>"))
	}
	checker, base := pulseClient(t, handler)
	results, err := checker.Run(context.Background(), []string{base + "/app.js"})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if results[0].Classification != ClassificationFallback {
		t.Fatalf("expected fallback, got %q", results[0].Classification)
	}
}

func TestPulseLoop(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, r.URL.Path, http.StatusFound)
	}))
	defer server.Close()
	client := fetch.New(fetch.Config{
		UserAgent:       "sever-test",
		Timeout:         5 * time.Second,
		MaxBodyBytes:    1024,
		MaxRedirectHops: 2,
	})
	checker := &PulseChecker{Client: client, Limiter: &throttleFake{}, Workers: 1}
	results, err := checker.Run(context.Background(), []string{server.URL + "/self"})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if results[0].Classification != ClassificationLoop {
		t.Fatalf("expected loop, got %q", results[0].Classification)
	}
}

func TestPulseTitleOnlyOnAlive(t *testing.T) {
	handler := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html><title>real page</title><body>x</body></html>"))
	}
	checker, base := pulseClient(t, handler)
	results, err := checker.Run(context.Background(), []string{base + "/page"})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if results[0].Classification != ClassificationAlive || results[0].Title != "real page" {
		t.Fatalf("alive title wrong: %+v", results[0])
	}
}

// failingLimiter refuses every Wait after the first N successes,
// driving all workers out of Run's pool.
type failingLimiter struct {
	allowed int
	mu      sync.Mutex
}

func (f *failingLimiter) Wait(_ context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.allowed <= 0 {
		return context.Canceled
	}
	f.allowed--
	return nil
}

// TestPulseRunReturnsWhenWorkersExitEarly pins the live-target deadlock:
// a limiter that fails every Wait empties the worker pool mid-run, and
// the feed loop must abort with ctx instead of blocking forever on
// work <- i. With the pre-fix code this test hangs.
func TestPulseRunReturnsWhenWorkersExitEarly(t *testing.T) {
	client := fetch.New(fetch.Config{
		UserAgent: "sever-test", Timeout: 2 * time.Second, MaxBodyBytes: 1024,
	})
	checker := &PulseChecker{
		Client:  client,
		Limiter: &failingLimiter{allowed: 0},
		Workers: 4,
	}
	urls := make([]string, 100)
	for i := range urls {
		urls[i] = "https://example.com/path"
	}

	done := make(chan struct{})
	var results []PulseResult
	go func() {
		results, _ = checker.Run(context.Background(), urls)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Run deadlocked: workers exited early but the feed loop blocked on work <- i")
	}
	if len(results) != len(urls) {
		t.Fatalf("results = %d, want allocated-for %d (empty is fine, hang is not)", len(results), len(urls))
	}
}
