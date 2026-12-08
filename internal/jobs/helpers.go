package jobs

import (
	"context"
	"errors"
	"net"
	"strings"
	"time"

	"github.com/forria/sever/internal/scout"
)

// timeNow is the clock seam for the runner (tests inject a fixed clock
// via a package variable swap).
var timeNow = time.Now

// dnsQueryTimeout bounds one typed re-resolve in the takeover
// candidate pass.
const dnsQueryTimeout = 10 * time.Second

// isTypedNXDomain reports whether the resolve error is the typed
// NXDOMAIN kind - genuine "name does not exist", never a transport
// failure. Timeouts and server failures are not absence evidence.
func isTypedNXDomain(err error) bool {
	if err == nil {
		return false
	}
	var resolveErr *scout.ResolveError
	if !errors.As(err, &resolveErr) {
		return false
	}
	return resolveErr.Kind == scout.ErrorNXDomain
}

// isNXDomainErrorText classifies a fetch error string as DNS absence:
// the crawl records `dial tcp: lookup <host>: no such host` (or the
// resolver's nxdomain wording) when the host is dead. Server failures
// and timeouts are transport noise and never match.
func isNXDomainErrorText(errorText string) bool {
	lower := strings.ToLower(errorText)
	return strings.Contains(lower, "no such host") || strings.Contains(lower, "nxdomain")
}

// isSchemeFallbackErrorText classifies a host pulse failure as worth
// one http:// retry: a refused port, the TLS-against-plaintext shapes
// (https spoken to an http-only endpoint), or the stdlib's
// plaintext-over-https response shape. DNS absence never matches -
// the dormancy branch consumes that error from the first attempt, and
// a dead name earns no second request. A clean 4xx/5xx never matches
// either - an answered server is not a scheme problem.
func isSchemeFallbackErrorText(errorText string) bool {
	lower := strings.ToLower(errorText)
	return strings.Contains(lower, "connection refused") ||
		strings.Contains(lower, "first record does not look like a tls handshake") ||
		strings.Contains(lower, "tls: handshake failure") ||
		strings.Contains(lower, "server gave http response to https client")
}

// hostingLabel returns the ASN org name when it contains any operator
// overlay substring (case-insensitive), empty otherwise. Label only:
// callers must never let it influence the gate class or action.
func hostingLabel(orgs []string, asnName string) string {
	if asnName == "" || len(orgs) == 0 {
		return ""
	}
	lower := strings.ToLower(asnName)
	for _, org := range orgs {
		if strings.Contains(lower, strings.ToLower(org)) {
			return asnName
		}
	}
	return ""
}

func secondsToDuration(seconds float64) time.Duration {
	return time.Duration(seconds * float64(time.Second))
}

func paceCtx(ctx context.Context, d time.Duration) error {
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

// resolveWithRetry retries a failed attribution lookup the configured
// number of times with the configured backoff, then returns the last
// result: absence-equals-customer per the gate decision record.
func resolveWithRetry(
	ctx context.Context, resolver scout.Resolver, hostname string, retries int, backoff time.Duration,
) ([]net.IPAddr, error) {
	addrs, err := resolver.LookupHost(ctx, hostname)
	for attempt := 0; attempt < retries && (err != nil || len(addrs) == 0); attempt++ {
		select {
		case <-ctx.Done():
			return addrs, ctx.Err()
		case <-time.After(backoff):
		}
		addrs, err = resolver.LookupHost(ctx, hostname)
	}
	return addrs, err
}
