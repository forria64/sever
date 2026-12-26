// Package takeover confirms CNAME takeover candidates: one GET per
// viable candidate, fingerprint match decides, evidence recorded. The
// fingerprint table lives in the attribution signature set, shared with
// the gate, so there is no drift.
package takeover

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/forria64/sever/internal/fetch"
	"github.com/forria64/sever/internal/signatures"
)

// Confirmation constants (hardcoded law).
const (
	confirmTimeout   = 15 * time.Second
	confirmBodyBytes = 65536
)

// Result is one confirmation outcome.
type Result struct {
	Hostname    string
	CNAMETarget string
	Service     string
	Viability   string
	Confirmed   bool
	Evidence    string
}

// Candidate is one CNAME match from the scout stage.
type Candidate struct {
	Hostname    string
	CNAMETarget string
	// NXDomain marks a typed NXDOMAIN on the CNAME target: the
	// confirmation path records DNS-absence evidence and skips the GET.
	NXDomain bool
}

// Limiter is the shared pacing interface for confirmation GETs.
type Limiter interface {
	Wait(ctx context.Context) error
}

// Confirmer runs the confirmation passes.
type Confirmer struct {
	Client  *fetch.Client
	Sets    *signatures.Sets
	Limiter Limiter
}

// ConfirmOne performs exactly one GET for the candidate: fingerprint
// match against the first 64KiB of the body decides. Only viable
// candidates are fetched; fuzzy ones are recorded unconfirmed. A
// candidate whose CNAME target typed NXDOMAIN skips the GET - the
// hostname cannot resolve, so DNS absence is the recorded evidence,
// never treated as confirmation.
func (c *Confirmer) ConfirmOne(ctx context.Context, candidate Candidate) Result {
	entry := c.matchFingerprintTable(candidate.CNAMETarget, candidate.NXDomain)
	if entry == nil {
		return Result{
			Hostname:    candidate.Hostname,
			CNAMETarget: candidate.CNAMETarget,
		}
	}
	result := Result{
		Hostname:    candidate.Hostname,
		CNAMETarget: candidate.CNAMETarget,
		Service:     entry.Name,
		Viability:   string(entry.Viability),
	}
	if candidate.NXDomain {
		// Dangling by DNS absence: no body fingerprint can exist, so
		// no GET. Confirmed stays false - the operator judges whether
		// the dangling service name is claimable.
		result.Evidence = "cname target NXDOMAIN"
		return result
	}
	if entry.Viability != signatures.ViabilityViable {
		return result
	}

	confirmCtx, cancel := context.WithTimeout(ctx, confirmTimeout)
	defer cancel()
	if c.Limiter != nil {
		if err := c.Limiter.Wait(confirmCtx); err != nil {
			result.Evidence = fmt.Sprintf("fetch failed: %v", err)
			return result
		}
	}
	fetched, err := c.Client.GetWithCap(confirmCtx, "https://"+candidate.Hostname, confirmBodyBytes)
	if err != nil {
		// The GET failing is not evidence either way.
		result.Evidence = fmt.Sprintf("fetch failed: %v", err)
		return result
	}
	body := fetched.Body
	if len(body) > confirmBodyBytes {
		body = body[:confirmBodyBytes]
	}
	// The candidate body lowercases once; fingerprint literals are
	// matched case-insensitively against it.
	bodyLower := strings.ToLower(string(body))
	for _, fingerprint := range entry.Fingerprints {
		if strings.Contains(bodyLower, strings.ToLower(fingerprint)) {
			result.Confirmed = true
			result.Evidence = fingerprint
			return result
		}
	}
	result.Evidence = "no fingerprint in body"
	return result
}

// matchFingerprintTable finds the attribution entry whose CNAME suffix
// matches the target (exact or dot-suffix), case-insensitive.
func (c *Confirmer) matchFingerprintTable(target string, nxDomain bool) *signatures.AttributionEntry {
	target = strings.ToLower(strings.TrimSuffix(target, "."))
	for i := range c.Sets.Attribution {
		entry := &c.Sets.Attribution[i]
		if entry.CNAMESuffix == "" {
			continue
		}
		if len(entry.Fingerprints) == 0 && (!nxDomain || !entry.NXDomain) {
			continue
		}
		if target == entry.CNAMESuffix || strings.HasSuffix(target, "."+entry.CNAMESuffix) {
			return entry
		}
	}
	return nil
}

// Run confirms every candidate fail-soft, one GET per viable
// candidate. The only error is a cancelled context.
func (c *Confirmer) Run(ctx context.Context, candidates []Candidate) ([]Result, error) {
	results := make([]Result, 0, len(candidates))
	for _, candidate := range candidates {
		select {
		case <-ctx.Done():
			return results, ctx.Err()
		default:
		}
		// ConfirmOne never fails (failures are evidence strings) - the
		// signature carries one value, not a pretend error.
		results = append(results, c.ConfirmOne(ctx, candidate))
	}
	return results, nil
}
