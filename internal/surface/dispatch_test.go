package surface

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeClock advances on demand: the ledger's clock seam.
type fakeClock struct {
	mu   sync.Mutex
	now  time.Time
	step time.Duration
}

func newFakeClock(start time.Time, step time.Duration) *fakeClock {
	return &fakeClock{now: start, step: step}
}

func (f *fakeClock) Now() time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.now = f.now.Add(f.step)
	return f.now
}

func TestLedgerParksAfterThresholdAndExpiryReleases(t *testing.T) {
	clock := newFakeClock(time.Unix(1700000000, 0), time.Minute)
	ledger := NewIPLedger(3, 300*time.Second)
	ledger.now = clock.Now
	ip := "192.0.2.1"

	if ledger.RecordTimeout(ip) {
		t.Fatal("first timeout must not park")
	}
	if ledger.RecordTimeout(ip) {
		t.Fatal("second timeout must not park")
	}
	if !ledger.RecordTimeout(ip) {
		t.Fatal("third consecutive timeout must park")
	}
	if ledger.Available(ip, clock.Now()) {
		t.Fatal("parked IP must be unavailable during cooldown")
	}

	// Success clears the consecutive count; a single later failure
	// must not re-park without three more.
	ledger.RecordSuccess(ip)
	if ledger.RecordTimeout(ip) {
		t.Fatal("success must reset the consecutive count")
	}

	// Walk the fake clock past the cooldown and confirm release.
	for i := 0; i < 6; i++ {
		clock.Now()
	}
	if !ledger.Available(ip, clock.Now()) {
		t.Fatal("IP must release after the cooldown expires")
	}
}

func TestLedgerDNSAbsenceNeverCounts(t *testing.T) {
	if TimeoutShapedText("fetching https://x.example.com/: dial tcp: lookup x.example.com: no such host") {
		t.Fatal("DNS absence must never classify as a timeout")
	}
	if TimeoutShapedText("fetching https://x.example.com/: status 503") {
		t.Fatal("HTTP status errors must never classify as a timeout")
	}
	for _, want := range []string{
		"fetching https://x/: context deadline exceeded (Client.Timeout exceeded while awaiting headers)",
		"fetching https://x/: Get \"https://x/\": Client.Timeout",
	} {
		if !TimeoutShapedText(want) {
			t.Fatalf("timeout shape not matched: %q", want)
		}
	}
}

func TestCoordinatorGroupsByIPAndBoundsConcurrency(t *testing.T) {
	var mu sync.Mutex
	active := 0
	maxActive := 0
	hostsCrawled := []string{}
	start := func(host string) {
		mu.Lock()
		active++
		if active > maxActive {
			maxActive = active
		}
		mu.Unlock()
	}
	stop := func(host string) {
		mu.Lock()
		active--
		hostsCrawled = append(hostsCrawled, host)
		mu.Unlock()
	}

	groups := map[string][]string{
		"192.0.2.1": {"a.example.com", "b.example.com", "c.example.com"},
		"192.0.2.2": {"d.example.com"},
	}
	coordinator := &Coordinator{
		Limits: CoordLimits{MaxGroups: 2, MaxConcurrentPerIP: 2},
		Ledger: NewIPLedger(3, time.Second),
	}
	result := coordinator.DispatchCrawl(context.Background(), groups,
		func(host string) error {
			start(host)
			stop(host)
			return nil
		})
	if maxActive > 3 {
		// 2 concurrent within one group plus 1 from the other group is
		// the tightest legal interleaving; 4 would breach a group cap.
		t.Fatalf("concurrency breached a limit: %d active", maxActive)
	}
	if len(result.Failed) != 0 || len(hostsCrawled) != 4 {
		t.Fatalf("dispatch wrong: failed=%v crawled=%d", result.Failed, len(hostsCrawled))
	}
	stat := result.GroupStats["192.0.2.1"]
	if stat == nil || stat.HostsTotal != 3 || stat.HostsFailed != 0 {
		t.Fatalf("group stat wrong: %+v", stat)
	}
}

func TestCoordinatorRecordsFailuresThroughOnHostDone(t *testing.T) {
	calls := []string{}
	coordinator := &Coordinator{
		Limits: CoordLimits{MaxGroups: 1, MaxConcurrentPerIP: 1},
		Ledger: NewIPLedger(1, time.Minute),
		OnHostDone: func(ip, host string, crawlErr error, failed bool) {
			calls = append(calls, host)
		},
	}
	groups := map[string][]string{
		"192.0.2.5": {"dead.example.com", "alive.example.com"},
	}
	result := coordinator.DispatchCrawl(context.Background(), groups,
		func(host string) error {
			if strings.HasPrefix(host, "dead") {
				return errors.New("crawl dead.example.com: boom")
			}
			return nil
		})
	if len(calls) != 2 {
		t.Fatalf("OnHostDone fired %d times, want 2", len(calls))
	}
	if !result.Failed["dead.example.com"] || result.Failed["alive.example.com"] {
		t.Fatalf("failed set wrong: %v", result.Failed)
	}
	stat := result.GroupStats["192.0.2.5"]
	if stat.HostsFailed != 1 || stat.HostsTotal != 2 {
		t.Fatalf("group stat wrong: %+v", stat)
	}
}

func TestCoordinatorCancelDuringParkExitsCleanly(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	ledger := NewIPLedger(1, 300*time.Second)
	if !ledger.RecordTimeout("192.0.2.9") {
		t.Fatal("threshold 1 must park on the first timeout")
	}
	coordinator := &Coordinator{
		Limits: CoordLimits{MaxGroups: 1, MaxConcurrentPerIP: 1},
		Ledger: ledger,
	}
	crawled := false
	cancel()
	result := coordinator.DispatchCrawl(ctx,
		map[string][]string{"192.0.2.9": {"parked.example.com"}},
		func(host string) error {
			crawled = true
			return nil
		})
	if crawled {
		t.Fatal("a parked IP under a canceled context must never crawl")
	}
	if len(result.Failed) != 0 {
		t.Fatalf("cancel must not record failures: %v", result.Failed)
	}
}
