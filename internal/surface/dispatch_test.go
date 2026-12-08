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

// TestCoordinatorGroupsByIPAndBoundsConcurrency pins the semaphore
// shape: crawls block inside the worker until every expected concurrent
// worker has arrived, so the observed concurrency maximum must equal
// the cap exactly - a broken semaphore either deadlocks the test or
// lets the maximum climb past it.
func TestCoordinatorGroupsByIPAndBoundsConcurrency(t *testing.T) {
	var mu sync.Mutex
	active := 0
	maxActive := 0
	hostsCrawled := []string{}

	// Three crawls run concurrently at the cap: two inside the first
	// group (per-IP cap 2) plus one from the second group (group cap
	// 2 admits both groups). The barrier releases them only after all
	// three have arrived, forcing the overlap a fast crawl would never
	// produce.
	const expectedConcurrent = 3
	arrived := make(chan struct{}, expectedConcurrent)
	release := make(chan struct{})
	groups := map[string][]string{
		"192.0.2.1": {"a.example.com", "b.example.com"},
		"192.0.2.2": {"d.example.com"},
	}

	coordinator := &Coordinator{
		Limits: CoordLimits{MaxGroups: 2, MaxConcurrentPerIP: 2},
		Ledger: NewIPLedger(3, time.Second),
	}
	go func() {
		// Release the barrier once the expected workers arrived, or
		// after a guard timeout so a deadlock fails instead of hangs.
		for i := 0; i < expectedConcurrent; i++ {
			select {
			case <-time.After(5 * time.Second):
				close(release)
				return
			case <-arrived:
			}
		}
		close(release)
	}()

	result := coordinator.DispatchCrawl(context.Background(), groups,
		func(host string) error {
			mu.Lock()
			active++
			if active > maxActive {
				maxActive = active
			}
			mu.Unlock()
			arrived <- struct{}{}
			<-release
			mu.Lock()
			active--
			hostsCrawled = append(hostsCrawled, host)
			mu.Unlock()
			return nil
		})
	if maxActive > expectedConcurrent {
		t.Fatalf("concurrency breached a limit: %d active", maxActive)
	}
	if len(result.Failed) != 0 || len(hostsCrawled) != expectedConcurrent {
		t.Fatalf("dispatch wrong: failed=%v crawled=%d", result.Failed, len(hostsCrawled))
	}
	stat := result.GroupStats["192.0.2.1"]
	if stat == nil || stat.HostsTotal != 2 || stat.HostsFailed != 0 {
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

// TestCoordinatorCancelDuringParkExitsCleanly pins the cancellation
// path inside the ledger's park wait: the IP is parked first and the
// context is already cancelled when dispatch starts - the worker
// observes ctx.Done inside waitAvailable's select (no wall-clock race)
// and must exit without crawling or recording a failure.
func TestCoordinatorCancelDuringParkExitsCleanly(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ledger := NewIPLedger(1, 300*time.Second)
	if !ledger.RecordTimeout("192.0.2.9") {
		t.Fatal("threshold 1 must park on the first timeout")
	}
	coordinator := &Coordinator{
		Limits: CoordLimits{MaxGroups: 1, MaxConcurrentPerIP: 1},
		Ledger: ledger,
	}

	crawled := false
	entered := make(chan struct{})
	// Cancel immediately: the park wait's select watches ctx.Done, so
	// the context is already cancelled when the worker enters
	// waitAvailable - the code path under test races no sleep. The
	// entered channel would only close inside crawl, which a parked IP
	// must never reach.
	cancel()
	result := coordinator.DispatchCrawl(ctx,
		map[string][]string{"192.0.2.9": {"parked.example.com"}},
		func(host string) error {
			close(entered)
			crawled = true
			return nil
		})
	select {
	case <-entered:
		t.Fatal("a parked IP under a canceled context must never crawl")
	default:
	}
	if crawled {
		t.Fatal("a parked IP under a canceled context must never crawl")
	}
	if len(result.Failed) != 0 {
		t.Fatalf("cancel must not record failures: %v", result.Failed)
	}
}

// TestCoordinatorRecordFetchTimeoutParksAndCounts pins the stat feed:
// timeout events counted through the coordinator land in the group's
// FetchTimeouts, the threshold crossing adds a ParkEvent, and a parked
// IP's host waits out the cooldown (CooldownRetries) before crawling.
func TestCoordinatorRecordFetchTimeoutParksAndCounts(t *testing.T) {
	// A 10ms clock step against a 10ms cooldown: the park survives the
	// first waitAvailable poll (the clock has not passed the expiry),
	// and the floored 10ms real wait releases it on the next poll.
	clock := newFakeClock(time.Unix(1700000000, 0), 10*time.Millisecond)
	ledger := NewIPLedger(2, 10*time.Millisecond)
	ledger.now = clock.Now
	coordinator := &Coordinator{
		Limits: CoordLimits{MaxGroups: 1, MaxConcurrentPerIP: 1},
		Ledger: ledger,
	}
	groups := map[string][]string{"192.0.2.7": {"slow.example.com"}}

	// Two timeout events arrive through the crawler-facing hook before
	// dispatch; the second crosses the threshold and parks the IP.
	coordinator.RecordFetchTimeout("192.0.2.7")
	coordinator.RecordFetchTimeout("192.0.2.7")

	// Unattributable and ledger-absent IPs are counted nowhere.
	coordinator.RecordFetchTimeout("")

	crawled := false
	result := coordinator.DispatchCrawl(context.Background(), groups,
		func(host string) error {
			crawled = true
			return nil
		})
	if !crawled {
		t.Fatal("the single host must eventually crawl after the cooldown")
	}
	stat := result.GroupStats["192.0.2.7"]
	if stat == nil {
		t.Fatal("group stat missing")
	}
	if stat.FetchTimeouts != 2 {
		t.Fatalf("fetch_timeouts = %d, want 2", stat.FetchTimeouts)
	}
	if stat.ParkEvents != 1 {
		t.Fatalf("park_events = %d, want 1", stat.ParkEvents)
	}
	if stat.CooldownRetries != 1 {
		t.Fatalf("cooldown_retries = %d, want 1 (the parked wait released)", stat.CooldownRetries)
	}
}
