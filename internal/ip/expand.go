package ip

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/forria64/sever/internal/fetch"
)

// InternetDBClient walks Shodan InternetDB at the configured pace. The
// 429 rule: one backoff retry, then degrade loudly listing unqueried
// addresses.
type InternetDBClient struct {
	HTTP        *http.Client
	Interval    time.Duration
	Backoff     time.Duration
	Unqueried   []string
	unqueriedMu sync.Mutex
}

// Result carries ports, cpes, and tags from one InternetDB record.
type InternetDBResult struct {
	Ports []string
	CPEs  []string
	Tags  []string
}

// Lookup queries one address with pacing and the 429 retry rule.
func (c *InternetDBClient) Lookup(ctx context.Context, addr netip.Addr) (InternetDBResult, error) {
	if paceErr := c.pace(ctx); paceErr != nil {
		return InternetDBResult{}, paceErr
	}
	result, retryable, err := c.fetch(ctx, addr)
	if err == nil {
		return result, nil
	}
	if !retryable {
		return InternetDBResult{}, err
	}
	// One backoff retry, then degrade loudly.
	if backoffErr := sleepCtx(ctx, c.Backoff); backoffErr != nil {
		return InternetDBResult{}, backoffErr
	}
	result, _, err = c.fetch(ctx, addr)
	if err == nil {
		return result, nil
	}
	c.degrade(addr)
	return InternetDBResult{}, fmt.Errorf("internetdb degraded: %w", err)
}

func (c *InternetDBClient) fetch(ctx context.Context, addr netip.Addr) (InternetDBResult, bool, error) {
	endpoint := fmt.Sprintf("https://internetdb.shodan.io/%s", addr.String())
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return InternetDBResult{}, false, err
	}
	res, err := fetch.DoRaw(c.HTTP, req, maxAttributionBodyBytes)
	if err != nil {
		return InternetDBResult{}, false, err
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode == http.StatusNotFound {
		return InternetDBResult{}, false, nil
	}
	if res.StatusCode == http.StatusTooManyRequests {
		return InternetDBResult{}, true, fmt.Errorf("status 429")
	}
	if res.StatusCode != http.StatusOK {
		return InternetDBResult{}, false, fmt.Errorf("status %d", res.StatusCode)
	}

	var payload struct {
		Ports []int    `json:"ports"`
		CPEs  []string `json:"cpes"`
		Tags  []string `json:"tags"`
	}
	if err := decodeJSON(res, &payload); err != nil {
		return InternetDBResult{}, false, err
	}
	result := InternetDBResult{
		Ports: intSliceToStrings(payload.Ports),
		CPEs:  payload.CPEs,
		Tags:  payload.Tags,
	}
	return result, false, nil
}

func decodeJSON(res *http.Response, out any) error {
	// The cap matches maxAttributionBodyBytes' contract: every keyless
	// attribution JSON read is bounded, including this one.
	return json.NewDecoder(io.LimitReader(res.Body, maxAttributionBodyBytes)).Decode(out)
}

func (c *InternetDBClient) degrade(addr netip.Addr) {
	c.unqueriedMu.Lock()
	defer c.unqueriedMu.Unlock()
	c.Unqueried = append(c.Unqueried, addr.String())
}

// Degraded reports the addresses the walker never queried.
func (c *InternetDBClient) Degraded() []string {
	c.unqueriedMu.Lock()
	defer c.unqueriedMu.Unlock()
	return c.Unqueried
}

// pace sleeps the configured interval between requests.
func (c *InternetDBClient) pace(ctx context.Context) error {
	if c.Interval <= 0 {
		return nil
	}
	return sleepCtx(ctx, c.Interval)
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func intSliceToStrings(values []int) []string {
	out := make([]string, 0, len(values))
	for _, value := range values {
		out = append(out, fmt.Sprintf("%d", value))
	}
	return out
}

// ExpandResult is the expansion outcome for one ASN.
type ExpandResult struct {
	ASN      int
	Prefixes []string
	Error    string
}

// RIPEstatPrefixes fetches announced prefixes for one ASN (paced,
// fail-soft). The Data API lives at stat.ripe.net; the older
// ripestat.data.ripe.net host answers NXDOMAIN.
func (a *Attributor) RIPEstatPrefixes(ctx context.Context, asn int) (ExpandResult, error) {
	endpoint := fmt.Sprintf(
		"https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS%d", asn)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return ExpandResult{ASN: asn}, err
	}
	if a.RIPEstatTimeout > 0 {
		fetchCtx, cancel := context.WithTimeout(ctx, a.RIPEstatTimeout)
		defer cancel()
		req = req.WithContext(fetchCtx)
	}
	res, err := fetch.DoRaw(a.HTTP, req, maxAttributionBodyBytes)
	if err != nil {
		return ExpandResult{ASN: asn}, err
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		return ExpandResult{ASN: asn}, fmt.Errorf("status %d", res.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, maxAttributionBodyBytes))
	if err != nil {
		return ExpandResult{ASN: asn}, err
	}
	var payload struct {
		Data struct {
			Prefixes []struct {
				Prefix string `json:"prefix"`
			} `json:"prefixes"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return ExpandResult{ASN: asn}, err
	}
	result := ExpandResult{ASN: asn}
	for _, prefix := range payload.Data.Prefixes {
		if prefix.Prefix != "" {
			result.Prefixes = append(result.Prefixes, prefix.Prefix)
		}
	}
	return result, nil
}

// SweepPrefixes runs the PTR reverse sweep over the given prefixes on
// its own query budget. Names are returned raw; the caller filters to
// the target suffix. The wildcard suppression baseline: any prefix
// whose PTR answers for random labels is skipped wholesale.
type SweepPrefixes struct {
	Resolver PTRResolver
	Budget   int
	Interval time.Duration
	// Deadline caps the whole sweep's wall clock time; zero means
	// uncapped (tests only - production wires a config value).
	Deadline time.Duration
	// Progress, when set, is called at progressEveryQueries intervals
	// with the number of queries spent so far.
	Progress func(spent int)
}

// PTRResolver is the reverse-DNS interface (fake in tests).
type PTRResolver interface {
	LookupAddr(ctx context.Context, addr string) ([]string, error)
}

// progressEveryQueries is the sweep progress event cadence. The
// budget is config; the cadence is an observability constant: a 2000
// query sweep emits at most three progress events before its final
// coverage line.
const progressEveryQueries = 500

// Run sweeps the prefixes, returning hostname candidates and the
// coverage fraction disclosed when the budget or the wall clock
// exhausts. The parent context is honored: cancellation returns
// ctx.Err() without a coverage line. A non-positive budget is an
// immediate no-op with zero coverage - the coverage fraction divides
// by the budget, so a zero denominator would report NaN.
func (s *SweepPrefixes) Run(
	ctx context.Context, prefixes []string,
) (names []string, queriesSpent int, coverageFraction float64, err error) {
	if s.Budget <= 0 {
		return nil, 0, 0, nil
	}
	sweepCtx := ctx
	if s.Deadline > 0 {
		var cancel context.CancelFunc
		sweepCtx, cancel = context.WithTimeout(ctx, s.Deadline)
		defer cancel()
	}

	spent := 0
	exhausted := false
	timedOut := false
loop:
	for _, prefix := range prefixes {
		parsed, parseErr := netip.ParsePrefix(prefix)
		if parseErr != nil {
			continue
		}
		hosts := hostsInPrefix(parsed)
		for _, host := range hosts {
			if ctx.Err() != nil {
				return names, spent, 0, ctx.Err()
			}
			if spent >= s.Budget {
				exhausted = true
				break loop
			}
			if sweepCtx.Err() != nil {
				timedOut = true
				break loop
			}
			spent++
			if s.Progress != nil && spent%progressEveryQueries == 0 {
				s.Progress(spent)
			}
			names_, lookupErr := s.Resolver.LookupAddr(sweepCtx, host)
			if lookupErr != nil || len(names_) == 0 {
				continue
			}
			name := strings.TrimSuffix(names_[0], ".")
			names = append(names, name)
		}
	}
	queriesSpent = spent
	switch {
	case exhausted:
		coverageFraction = float64(spent) / float64(s.Budget)
		err = fmt.Errorf("reverse sweep budget exhausted; disclosed coverage %.2f", coverageFraction)
	case timedOut:
		coverageFraction = float64(spent) / float64(s.Budget)
		err = fmt.Errorf("reverse sweep wall clock cap %s; disclosed coverage %.2f", s.Deadline, coverageFraction)
	}
	return names, queriesSpent, coverageFraction, err
}

// hostsInPrefix enumerates the host addresses of a prefix, capped at a
// /24 or /120 slice per prefix to keep the sweep bounded. Prefixes
// longer than the cap iterate only their own hosts: a /32 sweeps one
// address, never its /24 neighborhood.
func hostsInPrefix(prefix netip.Prefix) []string {
	var hosts []string
	if prefix.Addr().Is4() {
		base := prefix.Masked()
		octets := base.Addr().As4()
		hostCount := 256
		if prefix.Bits() > 24 {
			hostCount = 1 << (32 - prefix.Bits())
		}
		start := octets[3]
		current := start
		for i := 0; i < hostCount; i++ {
			octets[3] = current
			hosts = append(hosts, netip.AddrFrom4(octets).String())
			current++
		}
		return hosts
	}
	// IPv6: cap at a /120 slice; longer prefixes iterate only their own hosts.
	base := prefix.Masked()
	addr := base.Addr().As16()
	start := addr[15]
	current := start
	count := 256
	if prefix.Bits() > 120 {
		count = 1 << (128 - prefix.Bits())
	}
	for i := 0; i < count; i++ {
		addr[15] = current
		hosts = append(hosts, netip.AddrFrom16(addr).String())
		current++
	}
	return hosts
}
