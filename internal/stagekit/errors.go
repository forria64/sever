package stagekit

import (
	"errors"
	"net"
	"strings"

	"github.com/forria64/sever/internal/scout"
)

// IsDNSAbsence reports whether an error is typed DNS absence.
func IsDNSAbsence(err error) bool {
	if err == nil {
		return false
	}
	var resolveErr *scout.ResolveError
	if errors.As(err, &resolveErr) {
		return resolveErr.Kind == scout.ErrorNXDomain
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return dnsErr.IsNotFound
	}
	return false
}

// IsTypedNXDomain reports whether the resolve error is the typed
// NXDOMAIN kind - genuine "name does not exist", never a transport
// failure. Timeouts and server failures are not absence evidence.
func IsTypedNXDomain(err error) bool {
	if err == nil {
		return false
	}
	var resolveErr *scout.ResolveError
	if !errors.As(err, &resolveErr) {
		return false
	}
	return resolveErr.Kind == scout.ErrorNXDomain
}

// IsNXDomainErrorText classifies a fetch error string as DNS absence:
// the crawl records `dial tcp: lookup <host>: no such host` (or the
// resolver's nxdomain wording) when the host is dead. Server failures
// and timeouts are transport noise and never match.
func IsNXDomainErrorText(errorText string) bool {
	lower := strings.ToLower(errorText)
	return strings.Contains(lower, "no such host") || strings.Contains(lower, ": nxdomain")
}

// IsSchemeFallbackErrorText classifies a host pulse failure as worth
// one http:// retry: a refused port, the TLS-against-plaintext shapes
// (https spoken to an http-only endpoint), or the stdlib's
// plaintext-over-https response shape. DNS absence never matches -
// the dormancy branch consumes that error from the first attempt, and
// a dead name earns no second request. A clean 4xx/5xx never matches
// either - an answered server is not a scheme problem.
func IsSchemeFallbackErrorText(errorText string) bool {
	lower := strings.ToLower(errorText)
	return strings.Contains(lower, "connection refused") ||
		strings.Contains(lower, "first record does not look like a tls handshake") ||
		strings.Contains(lower, "tls: handshake failure") ||
		strings.Contains(lower, "server gave http response to https client")
}
