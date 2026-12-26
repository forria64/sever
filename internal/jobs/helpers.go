package jobs

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/forria64/sever/internal/scout"
	"github.com/forria64/sever/internal/signatures"
	"github.com/forria64/sever/internal/store"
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

// resolutionStatus classifies one ip-stage lookup outcome for the
// resolution partition: typed NXDOMAIN (and the stdlib text spelling
// for non-typed test resolvers) is absence, any other error or an
// empty address set is an error, and addresses are resolves.
func resolutionStatus(err error, addrs []net.IPAddr) string {
	if err == nil && len(addrs) > 0 {
		return "resolves"
	}
	if err != nil && (isTypedNXDomain(err) || isNXDomainErrorText(err.Error())) {
		return "nxdomain"
	}
	return "error"
}

// mailFindingsClean reports whether a mail collection is complete
// enough to replace the current-state findings and records sets: no
// collection error, no partial lookup failure, and a clean MX sweep so
// MX provider rows in the replacement set are real current evidence.
func mailFindingsClean(err error, result scout.MailResult, sweepErr error) bool {
	return mailReplacementSkipReason(err, result, sweepErr) == ""
}

// mailReplacementSkipReason names why a mail collection did not
// replace the current-state findings and records sets, for the run-log
// warn that keeps the skip visible to the operator. Empty means the
// collection is clean enough to replace.
func mailReplacementSkipReason(err error, result scout.MailResult, sweepErr error) string {
	switch {
	case err != nil:
		return fmt.Sprintf("collection error: %v", err)
	case result.Partial:
		return "partial resolver lookups"
	case scout.SweepHadMXError(sweepErr):
		return fmt.Sprintf("MX DNS sweep failed: %v", sweepErr)
	}
	return ""
}

// mailReplacementRecords builds the current-state mail record slice:
// collector records plus MX provider fingerprints, so one replacement
// transaction evicts stale MX provider rows and reinserts the current
// providers alongside the collector evidence.
func mailReplacementRecords(
	mailResult scout.MailResult, sweep []scout.SweepRecord, sigs *signatures.Sets,
) []store.MailRecord {
	records := make([]store.MailRecord, 0, len(mailResult.Records))
	for _, record := range mailResult.Records {
		records = append(records, store.MailRecord{
			Protocol: record.Protocol, Key: record.Key, Value: record.Value,
		})
	}
	for _, provider := range scout.FingerprintMailProviders(sweep, sigs) {
		records = append(records, store.MailRecord{
			Protocol: "mx", Key: "provider", Value: provider,
		})
	}
	return records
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
