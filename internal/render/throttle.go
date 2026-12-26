package render

import (
	"context"
	"errors"
	"math/rand/v2"
	"net/http"
	"net/url"
	"sync"
	"time"

	"golang.org/x/time/rate"
)

// hostGate serializes one host's reservations and waits so jitter cannot
// let a later request overtake an earlier reserved slot.
type hostGate struct {
	mu      sync.Mutex
	limiter *rate.Limiter
}

// Throttle is the per-host token bucket with jittered waits for the
// interception handler: browser-driven traffic respects the same rate
// the static crawl uses. One instance is shared by all renders of the
// engine and, when wired, by the static crawl so both draw from the
// same per-host buckets; the map grows with the distinct hosts the
// lane renders.
type Throttle struct {
	mu        sync.Mutex
	byHost    map[string]*hostGate
	burst     int
	perSecond float64
	jitter    float64
}

// NewThrottle builds the shared per-host throttle: requestsPerSecond
// with burst per host, waits jittered by up to jitter fraction. A
// non-positive burst floors at one so Reserve never fails.
func NewThrottle(requestsPerSecond float64, burst int, jitter float64) *Throttle {
	if burst < 1 {
		burst = 1
	}
	return &Throttle{
		byHost:    map[string]*hostGate{},
		burst:     burst,
		perSecond: requestsPerSecond,
		jitter:    jitter,
	}
}

// Wait blocks until one token is available for the request's host.
func (t *Throttle) Wait(ctx context.Context, host string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	gate := t.gateFor(host)
	gate.mu.Lock()
	defer gate.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	reserve := gate.limiter.Reserve()
	if !reserve.OK() {
		return errors.New("throttle reserve failed")
	}
	delay := reserve.Delay()
	if delay > 0 && t.jitter > 0 {
		jittered := time.Duration(float64(delay) * (1 + t.jitter*rand.Float64()))
		if jittered > delay {
			reserve.Cancel()
			if err := waitDelay(ctx, jittered); err != nil {
				return err
			}
			reserve = gate.limiter.Reserve()
			if !reserve.OK() {
				return errors.New("throttle reserve failed")
			}
			delay = reserve.Delay()
		}
	}
	defer reserve.Cancel()
	if delay <= 0 {
		if err := ctx.Err(); err != nil {
			return err
		}
		return nil
	}
	return waitDelay(ctx, delay)
}

func waitDelay(ctx context.Context, delay time.Duration) error {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func (t *Throttle) gateFor(host string) *hostGate {
	t.mu.Lock()
	defer t.mu.Unlock()
	gate, ok := t.byHost[host]
	if !ok {
		gate = &hostGate{limiter: rate.NewLimiter(rate.Limit(t.perSecond), t.burst)}
		t.byHost[host] = gate
	}
	return gate
}

// requestBudget counts serviced requests for one render and fails the
// route once the cap trips. The counter is mutex-guarded because
// Playwright runs each route handler on its own goroutine.
type requestBudget struct {
	mu       sync.Mutex
	limit    int
	serviced int
	// overCap records that a request was aborted by the cap, so the
	// render result can report incomplete subresource coverage.
	overCap bool
	// navigation carries the fetch result of the navigation request
	// (identified by Request.IsNavigationRequest): the main-frame
	// navigation whose response the caller classifies like a static
	// fetch.
	navResponse *navigationResponse
	// generation changes on resetNavigation so a late route handler
	// from the previous document cannot record into the new one.
	generation uint64
	// redirectTarget carries the destination of the first cross-host
	// redirect a serviced same-host request answered with: render-only
	// requests can see redirects the static crawl never observes.
	redirectTarget string
}

// navigationResponse is the navigation request's fetch outcome.
type navigationResponse struct {
	FinalURL    string
	StatusCode  int
	ContentType string
	Headers     map[string][]string
	Body        []byte
	Cookies     []*http.Cookie
	Truncated   bool
}

// claim reserves one request slot; false means the cap tripped and the
// caller must abort the route.
func (b *requestBudget) claim() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.serviced >= b.limit {
		b.overCap = true
		return false
	}
	b.serviced++
	return true
}

// overBudget reports whether the request cap aborted at least one
// serviced-render request.
func (b *requestBudget) overBudget() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.overCap
}

// navigationGeneration returns the current navigation generation for
// a route handler to present when recording its response.
func (b *requestBudget) navigationGeneration() uint64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.generation
}

// recordNavigation stores the first navigation response for the
// generation that issued the request; a stale handler from before a
// reset never overwrites the replacement document's response.
func (b *requestBudget) recordNavigation(nav navigationResponse, generation uint64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.navResponse == nil && b.generation == generation {
		b.navResponse = &nav
	}
}

// resetNavigation clears the recorded response and advances the
// generation before an explicit same-host re-navigation so the second
// document's response is the one classified with the DOM the caller
// receives.
func (b *requestBudget) resetNavigation() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.navResponse = nil
	b.generation++
}

// recordRedirect stores the first cross-host redirect destination;
// later redirects never overwrite it.
func (b *requestBudget) recordRedirect(target string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.redirectTarget == "" {
		b.redirectTarget = target
	}
}

// redirectedTo returns the recorded cross-host redirect destination,
// empty when none was seen.
func (b *requestBudget) redirectedTo() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.redirectTarget
}

// serviced reports the serviced request total.
func (b *requestBudget) servicedCount() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.serviced
}

// hasCapacity reports whether one more request fits under the cap.
func (b *requestBudget) hasCapacity() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.serviced < b.limit
}

// navigation returns the recorded navigation response, nil when the
// navigation request errored or never reached the fetch bridge.
func (b *requestBudget) navigation() *navigationResponse {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.navResponse
}

// context keys for the per-render budget and page host carried into
// the interception handler.
type contextKeyType int

const (
	budgetKey contextKeyType = iota
	pageHostKey
)

// requestPageHost extracts the page host stored in the context.
func requestPageHost(ctx context.Context) string {
	host, _ := ctx.Value(pageHostKey).(string)
	return host
}

// contextBudget extracts the request counter stored in the context.
func contextBudget(ctx context.Context) *requestBudget {
	budget, _ := ctx.Value(budgetKey).(*requestBudget)
	return budget
}

// sameHost reports whether the request URL's normalized host:port key
// matches the page's key exactly. The gate is about which server the
// browser talks to, not about scheme or path.
func sameHost(rawURL, pageHost string) bool {
	if pageHost == "" {
		return false
	}
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	key := hostPortKey(parsed)
	return key != "" && key == pageHost
}
