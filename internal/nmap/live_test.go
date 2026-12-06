package nmap

import (
	"context"
	"os"
	"testing"
	"time"
)

// Live probe of the full production path as the current user: Available
// resolves the auto mode via the SYN privilege probe, Scan then runs
// the working mode. Network-touching by design, so it only runs when
// SEVER_NMAP_LIVE is set - the repo law is that tests never touch the
// network, and this file is the sanctioned exception harness.
func TestBinaryScannerLiveAutoMode(t *testing.T) {
	if os.Getenv("SEVER_NMAP_LIVE") == "" {
		t.Skip("set SEVER_NMAP_LIVE=1 to run the live nmap probe")
	}
	scanner := NewScanner("", 300*time.Second, "auto")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	ok, detail := scanner.Available(ctx)
	if !ok {
		t.Skipf("nmap unavailable: %s", detail)
	}
	if !scanner.synProbed {
		t.Fatal("auto mode must probe SYN capability in Available")
	}
	if scanner.synCapable {
		t.Skip("environment has SYN privilege; unprivileged fallback not exercised")
	}
	records, err := scanner.Scan(ctx, "192.0.2.9", []int{80, 443})
	if err != nil {
		t.Fatalf("Scan with resolved connect mode: %v", err)
	}
	t.Logf("records: %d", len(records))
}
