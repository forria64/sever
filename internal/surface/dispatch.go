// Package surface hosts the crawl lanes. This file carries the
// crawl dispatch coordinator: per-IP host grouping, a failure ledger
// that parks tarpitting IPs behind a timed cooldown, and the lane
// semantics the surface stage consumes. The coordinator is
// stage-agnostic: crawl work arrives as a plain function, so this
// package keeps no dependency on jobs or store.
package surface

import (
	"context"
	"strings"
	"sync"
	"time"
)

// CoordLimits bounds the crawl dispatch: how many IP groups proceed
// in parallel (the crawl_lanes semantics: parallel destinations) and
// how many hosts within one group crawl concurrently.
type CoordLimits struct {
	MaxGroups          int
	MaxConcurrentPerIP int
}

// Coordinator drives grouped crawl dispatch around a per-IP failure
// ledger. The crawl work is a plain function so the coordinator never
// touches store, progress, or fetch types; the caller wraps its
// crawler into the function and derives IP attribution for fetch
// events through its own host-to-IP map.
type Coordinator struct {
	Limits CoordLimits
	Ledger *IPLedger

	// OnHostDone fires once per finished host with the crawl outcome:
	// the error the crawl function returned (nil on success) plus
	// whether the crawl produced no successful page data (allFetches,
	// set by the caller from its miner stats). The callback must be
	// safe for concurrent use: parallel workers inside one group call
	// it as each host finishes.
	OnHostDone func(ip, host string, crawlErr error, failed bool)

	// mu guards stats across DispatchCrawl and the RecordFetchTimeout
	// calls that arrive from the caller's OnFetchError hook while the
	// crawl runs. Pre-dispatch events (a second pass against an
	// already-parked IP) accumulate into pendingStats until the next
	// DispatchCrawl folds them into the matching group's stat.
	mu           sync.Mutex
	stats        map[string]*GroupStat
	pendingStats map[string]*GroupStat
}

// statFor returns the IP's live stat, creating one in the pending pool
// when dispatch has not started (or already finished) for that IP.
// The caller must hold c.mu.
func (c *Coordinator) statFor(ip string) *GroupStat {
	if stat, ok := c.stats[ip]; ok {
		return stat
	}
	if c.pendingStats == nil {
		c.pendingStats = map[string]*GroupStat{}
	}
	stat, ok := c.pendingStats[ip]
	if !ok {
		stat = &GroupStat{}
		c.pendingStats[ip] = stat
	}
	return stat
}

// RecordFetchTimeout counts one timeout-shaped fetch failure against
// an IP's group stat and parks the IP through the ledger when the
// consecutive count crosses the threshold. The caller's OnFetchError
// hook derives the IP; unattributable hosts (no resolved IP) are
// counted nowhere, matching the dispatch groups that also cannot
// carry them.
func (c *Coordinator) RecordFetchTimeout(ip string) {
	if c.Ledger == nil || ip == "" {
		return
	}
	parked := c.Ledger.RecordTimeout(ip)
	c.mu.Lock()
	defer c.mu.Unlock()
	stat := c.statFor(ip)
	stat.FetchTimeouts++
	if parked {
		stat.ParkEvents++
	}
}

// DispatchResult carries the per-host outcome map the surface stage
// turns into its crawlFailed set.
type DispatchResult struct {
	// Failed marks hosts whose crawl errored or produced nothing.
	Failed map[string]bool
	// GroupStats reports per-IP aggregates for the crawl-health row.
	GroupStats map[string]*GroupStat
}

// GroupStat is one IP's dispatch aggregate.
type GroupStat struct {
	HostsTotal      int
	HostsFailed     int
	HostsRecovered  int
	FetchTimeouts   int
	ParkEvents      int
	CooldownRetries int
}

// DispatchCrawl runs crawl over every host in groups concurrently:
// one goroutine per IP group bounded by MaxGroups, one of
// MaxConcurrentPerIP hosts within a group. Before each host, the
// goroutine waits out any active cooldown on its IP. The second
// pass reuses the same call with a fresh groups map; the ledger
// persists across passes, so a still-parked IP fails its remaining
// hosts fast.
//
// Timeout events reach the ledger exclusively through the crawler's
// OnFetchError hook (fed by the caller), so a failure at any fetch
// site counts once and host-level outcomes never double-count.
func (c *Coordinator) DispatchCrawl(
	ctx context.Context,
	groups map[string][]string,
	crawl func(host string) error,
) DispatchResult {
	result := DispatchResult{
		Failed:     map[string]bool{},
		GroupStats: map[string]*GroupStat{},
	}
	for ip, hosts := range groups {
		result.GroupStats[ip] = &GroupStat{HostsTotal: len(hosts)}
	}
	c.mu.Lock()
	c.stats = result.GroupStats
	// Fold the pre-dispatch events into their groups' stats; the rest
	// stay pending until a dispatch covers their IP.
	for ip, pending := range c.pendingStats {
		if stat, ok := c.stats[ip]; ok {
			stat.FetchTimeouts += pending.FetchTimeouts
			stat.ParkEvents += pending.ParkEvents
			stat.CooldownRetries += pending.CooldownRetries
			delete(c.pendingStats, ip)
		}
	}
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		c.stats = nil
		c.mu.Unlock()
	}()
	var mu sync.Mutex

	groupSem := make(chan struct{}, floorLimit(c.Limits.MaxGroups))
	var wg sync.WaitGroup
	for ip, hosts := range groups {
		if ctx.Err() != nil {
			break
		}
		groupSem <- struct{}{}
		wg.Add(1)
		go func(ip string, hosts []string) {
			defer wg.Done()
			defer func() { <-groupSem }()
			hostSem := make(chan struct{}, floorLimit(c.Limits.MaxConcurrentPerIP))
			var inner sync.WaitGroup
			// Every host in the group spawns immediately and blocks on
			// hostSem, so a wildcard-bloated group parks goroutines per
			// lane. The gate caps wildcarded hosts at one representative
			// per zone and crawlable classes come from real discovery,
			// so the parked set stays bounded by the subdomain cap.
			for _, host := range hosts {
				if ctx.Err() != nil {
					break
				}
				inner.Add(1)
				go func(host string) {
					defer inner.Done()
					// Acquire inside the worker: the spawner must never
					// block on its own children or the group deadlocks.
					hostSem <- struct{}{}
					defer func() { <-hostSem }()
					retried, waitErr := c.Ledger.waitAvailable(ctx, ip)
					mu.Lock()
					if waitErr == nil && retried {
						result.GroupStats[ip].CooldownRetries++
					}
					mu.Unlock()
					if waitErr != nil {
						return
					}
					crawlErr := crawl(host)
					success := crawlErr == nil
					mu.Lock()
					if !success {
						result.Failed[host] = true
						result.GroupStats[ip].HostsFailed++
					}
					mu.Unlock()
					if c.OnHostDone != nil {
						c.OnHostDone(ip, host, crawlErr, !success)
					}
					if success {
						c.Ledger.RecordSuccess(ip)
					}
				}(host)
			}
			inner.Wait()
		}(ip, hosts)
	}
	wg.Wait()
	return result
}

// floorLimit floors a group or per-IP limit at one: a non-positive
// semaphore capacity would deadlock every acquire.
func floorLimit(limit int) int {
	if limit < 1 {
		return 1
	}
	return limit
}

// minParkWait floors the cooldown wait: a zero or negative remaining
// delay must sleep briefly rather than tight-spin on the clock.
const minParkWait = 10 * time.Millisecond

// TimeoutShapedText classifies a crawl fetch error string as a
// timeout signature: the server accepted the connection and never
// answered (header-deadline and client-timeout wording). DNS absence
// never matches - that is dormancy evidence, not provider hostility.
func TimeoutShapedText(errorText string) bool {
	lower := strings.ToLower(errorText)
	return strings.Contains(lower, "context deadline exceeded") ||
		strings.Contains(lower, "client.timeout")
}

// IPLedger counts consecutive timeout-shaped crawl failures per IP
// and parks a crossing IP behind a timed cooldown. All methods are
// safe for concurrent use: dispatch goroutines within one group touch
// the same IP's entry.
type IPLedger struct {
	mu          sync.Mutex
	consecutive map[string]int
	parkedUntil map[string]time.Time
	threshold   int
	cooldown    time.Duration
	now         func() time.Time
}

// NewIPLedger builds the per-IP failure ledger with the config's
// threshold and cooldown. A non-positive threshold floors at one.
func NewIPLedger(threshold int, cooldown time.Duration) *IPLedger {
	if threshold < 1 {
		threshold = 1
	}
	return &IPLedger{
		consecutive: map[string]int{},
		parkedUntil: map[string]time.Time{},
		threshold:   threshold,
		cooldown:    cooldown,
		now:         time.Now,
	}
}

// RecordTimeout counts one timeout-shaped failure and parks the IP
// when the count crosses the threshold. DNS absence must never reach
// here - the caller filters.
func (l *IPLedger) RecordTimeout(ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.consecutive[ip]++
	if l.consecutive[ip] < l.threshold {
		return false
	}
	l.parkedUntil[ip] = l.now().Add(l.cooldown)
	l.consecutive[ip] = 0
	return true
}

// RecordSuccess clears the consecutive count: an answered server is
// not tarpitting, whatever its history.
func (l *IPLedger) RecordSuccess(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.consecutive, ip)
}

// Available reports whether the IP is out of cooldown at now.
func (l *IPLedger) Available(ip string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	until, parked := l.parkedUntil[ip]
	return !parked || now.After(until)
}

// waitAvailable blocks until the IP exits cooldown or the context
// ends. The boolean reports a cooldown retry: the caller counted a
// wait, so the health row's cooldown_retries reflects it. A re-park
// that lands while the waiter sleeps loops back around: it keeps
// waiting until the new park expires, and the retry count grows by
// one per completed wait, not per park event.
func (l *IPLedger) waitAvailable(ctx context.Context, ip string) (bool, error) {
	retried := false
	for {
		now := l.now()
		if l.Available(ip, now) {
			return retried, nil
		}
		l.mu.Lock()
		until := l.parkedUntil[ip]
		l.mu.Unlock()
		delay := until.Sub(now)
		if delay < minParkWait {
			// Floor the wait: a zero or negative delay would tight-spin
			// on the clock instead of sleeping.
			delay = minParkWait
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return retried, ctx.Err()
		case <-timer.C:
			retried = true
		}
	}
}
