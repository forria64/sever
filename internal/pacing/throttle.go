// Package pacing provides the shared per-host token bucket used by
// the crawl, spec, enum, and pulse lanes so concurrent workers never
// fire at the same host simultaneously.
package pacing

import (
	"context"
	"math/rand/v2"
	"sync"
	"time"

	"golang.org/x/time/rate"
)

// Throttle is the per-host token bucket with jittered waits: two
// goroutines crawling the same host never fire simultaneously.
type Throttle struct {
	mu      sync.Mutex
	limiter *rate.Limiter
	jitter  float64
}

// NewThrottle builds the bucket: requestsPerSecond with burst, waits
// jittered by up to jitter fraction (0.5 means up to half the reserve
// time). A non-positive burst would make every Reserve fail, so it
// floors at one.
func NewThrottle(requestsPerSecond float64, burst int, jitter float64) *Throttle {
	if burst < 1 {
		burst = 1
	}
	return &Throttle{
		limiter: rate.NewLimiter(rate.Limit(requestsPerSecond), burst),
		jitter:  jitter,
	}
}

// Wait blocks until one token is available with the jitter applied.
func (t *Throttle) Wait(ctx context.Context) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	reserve := t.limiter.Reserve()
	if !reserve.OK() {
		return context.Canceled
	}
	delay := reserve.Delay()
	if delay <= 0 {
		return nil
	}
	if t.jitter > 0 {
		// Package-level rand/v2 functions are safe for concurrent use:
		// one Throttle is shared by all pulse workers.
		jittered := time.Duration(float64(delay) * (1 + t.jitter*rand.Float64()))
		if jittered > delay {
			reserve.Cancel()
			if err := waitThrottle(ctx, jittered); err != nil {
				return err
			}
			reserve = t.limiter.Reserve()
			if !reserve.OK() {
				return context.Canceled
			}
			delay = reserve.Delay()
			if delay <= 0 {
				return nil
			}
		}
	}
	if err := waitThrottle(ctx, delay); err != nil {
		reserve.Cancel()
		return err
	}
	return nil
}

func waitThrottle(ctx context.Context, delay time.Duration) error {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
