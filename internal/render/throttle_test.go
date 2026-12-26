package render

import (
	"context"
	"errors"
	"sync"
	"testing"
)

func TestRequestBudgetClaimsAndCaps(t *testing.T) {
	budget := &requestBudget{limit: 2}
	if !budget.claim() {
		t.Fatal("first claim must succeed")
	}
	if !budget.claim() {
		t.Fatal("second claim must succeed")
	}
	if budget.claim() {
		t.Fatal("third claim must fail at the cap")
	}
	if !budget.overBudget() {
		t.Fatal("aborted claim must mark the request budget exhausted")
	}
	if budget.servicedCount() != 2 {
		t.Fatalf("serviced %d, want 2", budget.servicedCount())
	}
}

func TestRequestBudgetZeroLimitFailsClosed(t *testing.T) {
	budget := &requestBudget{}
	if budget.claim() {
		t.Fatal("zero-limit budget must fail closed")
	}
	if !budget.overBudget() {
		t.Fatal("zero-limit budget must report exhaustion")
	}
}

func TestRequestBudgetNavigationRecordedOnce(t *testing.T) {
	budget := &requestBudget{}
	generation := budget.navigationGeneration()
	budget.recordNavigation(navigationResponse{StatusCode: 200}, generation)
	budget.recordNavigation(navigationResponse{StatusCode: 500}, generation)
	nav := budget.navigation()
	if nav == nil || nav.StatusCode != 200 {
		t.Fatalf("navigation must keep the first record: %+v", nav)
	}
}

func TestRequestBudgetResetNavigationReplacesResponse(t *testing.T) {
	budget := &requestBudget{}
	generation := budget.navigationGeneration()
	budget.recordNavigation(navigationResponse{StatusCode: 200}, generation)
	budget.resetNavigation()
	budget.recordNavigation(navigationResponse{StatusCode: 403}, generation)
	if nav := budget.navigation(); nav != nil {
		t.Fatalf("stale generation must not record after reset: %+v", nav)
	}
	budget.recordNavigation(navigationResponse{StatusCode: 403}, budget.navigationGeneration())
	nav := budget.navigation()
	if nav == nil || nav.StatusCode != 403 {
		t.Fatalf("reset navigation must record the replacement response: %+v", nav)
	}
}

func TestSameHostGate(t *testing.T) {
	tests := []struct {
		name     string
		url      string
		pageHost string
		want     bool
	}{
		{"same host", "https://example.com/x.js", "example.com:443", true},
		{"same host non-default port", "https://example.com:8443/x.js", "example.com:8443", true},
		{"same host http default port", "http://example.com/x.js", "example.com:80", true},
		{"case-insensitive", "https://EXAMPLE.com/x.js", "example.com:443", true},
		{"different port", "https://example.com:8443/x.js", "example.com:443", false},
		{"scheme downgrade", "http://example.com/x.js", "example.com:443", false},
		{"different host", "https://cdn.example.net/x.js", "example.com:443", false},
		{"page host empty", "https://example.com/", "", false},
		{"unparseable", "://bad", "example.com:443", false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := sameHost(test.url, test.pageHost); got != test.want {
				t.Fatalf("sameHost(%q, %q) = %v, want %v",
					test.url, test.pageHost, got, test.want)
			}
		})
	}
}

func TestPageHostKeepsPortAndFillsDefault(t *testing.T) {
	tests := []struct {
		url  string
		want string
	}{
		{"https://example.com/path", "example.com:443"},
		{"https://Example.COM:8443/path", "example.com:8443"},
		{"http://example.com/path", "example.com:80"},
		{"", ""},
	}
	for _, test := range tests {
		if got := pageHost(test.url); got != test.want {
			t.Fatalf("pageHost(%q) = %q, want %q", test.url, got, test.want)
		}
	}
}

func TestThrottlePerHostLimiter(t *testing.T) {
	throttle := NewThrottle(1000, 10, 0)
	if err := throttle.Wait(context.Background(), "example.com"); err != nil {
		t.Fatalf("first wait: %v", err)
	}
	if len(throttle.byHost) != 1 {
		t.Fatalf("limiter map size %d, want 1", len(throttle.byHost))
	}
	if err := throttle.Wait(context.Background(), "other.example.org"); err != nil {
		t.Fatalf("second host wait: %v", err)
	}
	if len(throttle.byHost) != 2 {
		t.Fatalf("limiter map size %d, want 2", len(throttle.byHost))
	}
}

// TestThrottleWaitHonorsContextCancel pins the cancel path: Reserve
// with an immediate token succeeds before any wait, so a canceled
// context surfaces through the token-bucket delay only when the host
// is rate-limited. The test drives that by pre-draining the burst.
func TestThrottleWaitHonorsContextCancel(t *testing.T) {
	throttle := NewThrottle(0.0001, 1, 0)
	// Drain the burst so the next Reserve carries a delay.
	if err := throttle.Wait(context.Background(), "example.com"); err != nil {
		t.Fatalf("burst wait: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := throttle.Wait(ctx, "example.com"); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled wait error = %v, want context.Canceled", err)
	}
}

func TestThrottleWaitRejectsCanceledContextWithAvailableToken(t *testing.T) {
	throttle := NewThrottle(1000, 10, 0)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := throttle.Wait(ctx, "example.com"); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled fast-path wait error = %v, want context.Canceled", err)
	}
}

func TestThrottleConcurrentHostsShareMap(t *testing.T) {
	throttle := NewThrottle(500, 5, 0)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = throttle.Wait(context.Background(), "example.com")
		}()
	}
	wg.Wait()
	if len(throttle.byHost) != 1 {
		t.Fatalf("concurrent waits must share one limiter, got %d", len(throttle.byHost))
	}
}
