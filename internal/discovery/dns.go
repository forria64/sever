// Package discovery runs the passive stage: keyless subdomain enumeration,
// archive URL pulls, the DNS sweep, wildcard detection, bounded
// permutation resolution, RDAP, and mail posture. The target itself is
// never probed here; only third-party services and DNS are touched.
package discovery

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strings"
)

// Resolver abstracts the DNS queries the discovery stage needs, backed by
// miekg/dns in production and a fake in tests.
type Resolver interface {
	// LookupHost returns A/AAAA addresses for the name.
	LookupHost(ctx context.Context, name string) ([]net.IPAddr, error)
	// LookupCNAME returns the canonical target, empty when none.
	LookupCNAME(ctx context.Context, name string) (string, error)
	// LookupTXT returns the TXT strings for the name.
	LookupTXT(ctx context.Context, name string) ([]string, error)
	// LookupMX, LookupNS, LookupSOA and LookupCAA cover the sweep.
	LookupMX(ctx context.Context, name string) ([]*net.MX, error)
	LookupNS(ctx context.Context, name string) ([]*net.NS, error)
	LookupSOA(ctx context.Context, name string) (*SOARecord, error)
	LookupCAA(ctx context.Context, name string) ([]*CAARecord, error)
}

// CAARecord is one CAA resource record.
type CAARecord struct {
	Flag  uint8
	Tag   string
	Value string
}

// SOARecord is one SOA resource record.
type SOARecord struct {
	Ns      string
	Mbox    string
	Serial  uint32
	Refresh uint32
	Retry   uint32
	Expire  uint32
	Minttl  uint32
}

// ErrorKind distinguishes NXDOMAIN from other failures so callers can
// treat "name does not exist" and "resolver broke" differently.
type ErrorKind int

const (
	ErrorNone ErrorKind = iota
	ErrorNXDomain
	ErrorServerFailure
	ErrorTimeout
	// ErrorOther covers every remaining rcode (REFUSED, FORMERR, ...):
	// not absence, not resolver breakage, never wildcard evidence.
	ErrorOther
)

// ResolveError carries the kind so callers can errors.As it.
type ResolveError struct {
	Kind ErrorKind
	Name string
	Err  error
}

// Error implements error.
func (e *ResolveError) Error() string {
	return fmt.Sprintf("resolve %s: kind %d: %v", e.Name, e.Kind, e.Err)
}

// Unwrap exposes the cause.
func (e *ResolveError) Unwrap() error {
	return e.Err
}

// IsNXDomain reports whether the error is typed DNS absence.
func (e *ResolveError) IsNXDomain() bool {
	return e != nil && e.Kind == ErrorNXDomain
}

// WildcardBaseline captures the apex's wildcard posture from two
// random-label probes.
type WildcardBaseline struct {
	ApexWildcarded bool
	DeepWildcarded bool
}

// wildcardLabelLength is the random hex label length for the baseline
// probes (hardcoded law).
const wildcardLabelLength = 24

// DetectWildcard probes the apex with random labels: a hit means
// NXDOMAIN verdicts on this apex are unreliable; a second hit on a
// deeper label means even discovered names are meaningless as takeover
// signals.
func DetectWildcard(ctx context.Context, resolver Resolver, apex string) (WildcardBaseline, error) {
	label, err := randomHexLabel()
	if err != nil {
		return WildcardBaseline{}, err
	}
	if !resolves(ctx, resolver, label+"."+apex) {
		return WildcardBaseline{}, nil
	}
	deepLabel, err := randomHexLabel()
	if err != nil {
		return WildcardBaseline{}, err
	}
	return WildcardBaseline{
		ApexWildcarded: true,
		DeepWildcarded: resolves(ctx, resolver, deepLabel+"."+label+"."+apex),
	}, nil
}

// resolves reports whether the name answers with addresses. Only a
// clean answer counts as wildcard evidence: NXDOMAIN and every other
// failure (timeout, REFUSED) mean unknown, never wildcarded - one flaky
// query must not suppress the permutation stage.
func resolves(ctx context.Context, resolver Resolver, name string) bool {
	addrs, err := resolver.LookupHost(ctx, name)
	return err == nil && len(addrs) > 0
}

func randomHexLabel() (string, error) {
	const halfBytes = wildcardLabelLength / 2
	buf := make([]byte, halfBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("wildcard label: %w", err)
	}
	return hex.EncodeToString(buf), nil
}

// SweepRecord is one DNS record result.
type SweepRecord struct {
	Owner string
	RType string
	Value string
}

// SweepError carries the owner and record type of one failed sweep
// query so callers can classify partial sweep outcomes without
// inspecting error text.
type SweepError struct {
	Owner string
	RType string
	Err   error
}

// Error renders the failed sweep query with its owner and record type.
func (e *SweepError) Error() string {
	return fmt.Sprintf("%s %s: %v", e.Owner, e.RType, e.Err)
}

// Unwrap exposes the underlying resolver error.
func (e *SweepError) Unwrap() error {
	return e.Err
}

// SweepHadMXError reports whether a SweepTarget error carries a failed
// MX query, following joined and wrapped error trees.
func SweepHadMXError(err error) bool {
	if err == nil {
		return false
	}
	switch wrapped := err.(type) {
	case *SweepError:
		return strings.EqualFold(wrapped.RType, "MX")
	case interface{ Unwrap() []error }:
		for _, child := range wrapped.Unwrap() {
			if SweepHadMXError(child) {
				return true
			}
		}
		return false
	case interface{ Unwrap() error }:
		return SweepHadMXError(wrapped.Unwrap())
	default:
		return false
	}
}

// SweepTarget runs the full DNS sweep over the target: A, AAAA, CNAME,
// NS, MX, SOA, CAA, TXT, plus _dmarc TXT. Failures are per-record-type
// fail-soft: a missing type is recorded as absent, a broken type is
// reported once.
func SweepTarget(ctx context.Context, resolver Resolver, target string) ([]SweepRecord, error) {
	var records []SweepRecord
	var errs []error

	collect := func(rtype string, owner string, fn func() ([]string, error)) {
		values, err := fn()
		if err != nil {
			if isAbsence(err) {
				return
			}
			errs = append(errs, &SweepError{Owner: owner, RType: rtype, Err: err})
			return
		}
		for _, value := range values {
			if value == "" {
				continue
			}
			records = append(records, SweepRecord{Owner: owner, RType: rtype, Value: value})
		}
	}

	aRecords, aErr := resolveAddrs(ctx, resolver, target)
	if aErr != nil && !isAbsence(aErr) {
		errs = append(errs, &SweepError{Owner: target, RType: "A/AAAA", Err: aErr})
	}
	for _, addr := range aRecords {
		rtype := "A"
		if strings.Contains(addr, ":") {
			rtype = "AAAA"
		}
		records = append(records, SweepRecord{Owner: target, RType: rtype, Value: addr})
	}

	collect("CNAME", target, func() ([]string, error) {
		cname, err := resolver.LookupCNAME(ctx, target)
		if err != nil {
			return nil, err
		}
		if cname == "" {
			return nil, nil
		}
		return []string{cname}, nil
	})
	collect("NS", target, func() ([]string, error) {
		servers, err := resolver.LookupNS(ctx, target)
		if err != nil {
			return nil, err
		}
		values := make([]string, 0, len(servers))
		for _, server := range servers {
			values = append(values, server.Host)
		}
		return values, nil
	})
	collect("MX", target, func() ([]string, error) {
		exchanges, err := resolver.LookupMX(ctx, target)
		if err != nil {
			return nil, err
		}
		values := make([]string, 0, len(exchanges))
		for _, exchange := range exchanges {
			values = append(values, exchange.Host)
		}
		return values, nil
	})
	collect("SOA", target, func() ([]string, error) {
		soa, err := resolver.LookupSOA(ctx, target)
		if err != nil {
			return nil, err
		}
		if soa == nil {
			return nil, nil
		}
		return []string{soa.Ns}, nil
	})
	collect("CAA", target, func() ([]string, error) {
		caaRecords, err := resolver.LookupCAA(ctx, target)
		if err != nil {
			return nil, err
		}
		values := make([]string, 0, len(caaRecords))
		for _, caa := range caaRecords {
			values = append(values, caa.Value)
		}
		return values, nil
	})
	collect("TXT", target, func() ([]string, error) {
		return resolver.LookupTXT(ctx, target)
	})
	collect("TXT", "_dmarc."+target, func() ([]string, error) {
		return resolver.LookupTXT(ctx, dmarcOwnerPrefix+"."+target)
	})

	if len(errs) > 0 {
		return records, joinErrors(errs)
	}
	return records, nil
}

func resolveAddrs(ctx context.Context, resolver Resolver, name string) ([]string, error) {
	addrs, err := resolver.LookupHost(ctx, name)
	if err != nil {
		return nil, err
	}
	values := make([]string, 0, len(addrs))
	for _, addr := range addrs {
		values = append(values, addr.String())
	}
	return values, nil
}

func isAbsence(err error) bool {
	var resolveErr *ResolveError
	if !errors.As(err, &resolveErr) {
		return false
	}
	return resolveErr.Kind == ErrorNXDomain
}

// joinErrors folds a sweep's per-host errors into one value. errors.Join
// keeps every error unwrappable: callers classifying multi-type failures
// still reach each typed ResolveError.
func joinErrors(errs []error) error {
	return errors.Join(errs...)
}
