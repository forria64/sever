package pacing

import (
	"context"
	"errors"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

func TestThrottleFloorsBurstAtOne(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		throttle := NewThrottle(2, 0, 0)
		ctx := context.Background()
		start := time.Now()
		if err := throttle.Wait(ctx); err != nil {
			t.Fatalf("first Wait: %v", err)
		}
		if elapsed := time.Since(start); elapsed != 0 {
			t.Fatalf("first Wait elapsed = %v, want 0", elapsed)
		}
		if err := throttle.Wait(ctx); err != nil {
			t.Fatalf("second Wait: %v", err)
		}
		if elapsed := time.Since(start); elapsed != 500*time.Millisecond {
			t.Fatalf("second Wait elapsed = %v, want 500ms", elapsed)
		}
	})
}

func TestThrottleBurstAllowsConfiguredRequests(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		throttle := NewThrottle(1, 2, 0)
		ctx := context.Background()
		start := time.Now()
		for i := 0; i < 2; i++ {
			if err := throttle.Wait(ctx); err != nil {
				t.Fatalf("Wait %d: %v", i, err)
			}
		}
		if elapsed := time.Since(start); elapsed != 0 {
			t.Fatalf("burst waits elapsed = %v, want 0", elapsed)
		}
		if err := throttle.Wait(ctx); err != nil {
			t.Fatalf("third Wait: %v", err)
		}
		if elapsed := time.Since(start); elapsed != time.Second {
			t.Fatalf("third Wait elapsed = %v, want 1s", elapsed)
		}
	})
}

func TestThrottleJitterWidensDelay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		throttle := NewThrottle(2, 1, 0.5)
		ctx := context.Background()
		if err := throttle.Wait(ctx); err != nil {
			t.Fatalf("first Wait: %v", err)
		}
		start := time.Now()
		if err := throttle.Wait(ctx); err != nil {
			t.Fatalf("second Wait: %v", err)
		}
		elapsed := time.Since(start)
		if elapsed < 500*time.Millisecond || elapsed > 750*time.Millisecond {
			t.Fatalf("jittered Wait elapsed = %v, want within [500ms, 750ms]", elapsed)
		}
	})
}

func TestThrottleWaitHonorsContextDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		throttle := NewThrottle(1, 1, 0)
		if err := throttle.Wait(context.Background()); err != nil {
			t.Fatalf("first Wait: %v", err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer cancel()
		start := time.Now()
		err := throttle.Wait(ctx)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Wait error = %v, want context.DeadlineExceeded", err)
		}
		if elapsed := time.Since(start); elapsed != 100*time.Millisecond {
			t.Fatalf("Wait elapsed = %v, want 100ms", elapsed)
		}
	})
}

func TestThrottleWaitReturnsCanceledContext(t *testing.T) {
	throttle := NewThrottle(1, 1, 0)
	if err := throttle.Wait(context.Background()); err != nil {
		t.Fatalf("first Wait: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := throttle.Wait(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("Wait error = %v, want context.Canceled", err)
	}
}

func TestThrottleSerializesConcurrentWaiters(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		throttle := NewThrottle(2, 1, 0)
		start := time.Now()
		var waitGroup sync.WaitGroup
		for i := 0; i < 2; i++ {
			waitGroup.Go(func() {
				if err := throttle.Wait(context.Background()); err != nil {
					t.Errorf("Wait: %v", err)
				}
			})
		}
		waitGroup.Wait()
		if elapsed := time.Since(start); elapsed != 500*time.Millisecond {
			t.Fatalf("concurrent Wait elapsed = %v, want 500ms", elapsed)
		}
	})
}
