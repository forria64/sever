package scout

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

// errSPFLookupCap is the RFC 7208 10-lookup cap sentinel: expandSPF
// returns it when the counted mechanisms exhaust the budget.
var errSPFLookupCap = fmt.Errorf("RFC 7208 10-lookup cap exceeded")

// Mail protocol constants (hardcoded law).
const (
	spfVersionPrefix    = "v=spf1"
	dmarcOwnerPrefix    = "_dmarc"
	dmarcVersionPrefix  = "v=dmarc1"
	tlsRPToOwnerPrefix  = "_smtp._tls"
	tlsRPTVersionPrefix = "v=tlsrptv1"
	bimiOwnerPrefix     = "default._bimi"
	bimiVersionPrefix   = "v=bimi1"
	mtaSTSOwnerPrefix   = "_mta-sts"
	mtaSTSVersionPrefix = "v=stsv1"

	// spfMaxDNSLookups is the RFC 7208 10-lookup cap; the counted
	// mechanisms are include, redirect, a, mx, ptr, and exists (RFC 7208
	// section 4.6.4).
	spfMaxDNSLookups = 10
	// dmarcMaxWalkUpLevels bounds the org-domain walk-up.
	dmarcMaxWalkUpLevels = 5
)

// dkimSelectors are the common selector names probed (hardcoded law).
var dkimSelectors = []string{
	"google", "selector1", "selector2", "s1", "s2", "k1", "default",
	"dkim", "mail", "smtp", "mandrill", "zendesk1", "zendesk2", "mte1",
	"mte2", "everlytickey1", "everlytickey2", "eversrv1", "bounce", "fb",
}

// MailFinding is one mail posture observation.
type MailFinding struct {
	Severity string
	Protocol string
	Detail   string
}

// MailRecord is one structured per-protocol value.
type MailRecord struct {
	Protocol string
	Key      string
	Value    string
}

// MailResult bundles findings and structured records. Partial is set
// when at least one resolver lookup failed for a reason other than
// absence: the findings describe an outage-affected view, never a
// clean current-state snapshot.
type MailResult struct {
	Findings  []MailFinding
	Records   []MailRecord
	Spoofable bool
	Partial   bool
}

type mailCollector struct {
	result MailResult
	// spfUnknown is set when the SPF lookup failed for a reason other
	// than absence (transport error): no policy was observed, so the
	// verdict cannot claim spoofability - a DNS outage is never
	// evidence.
	spfUnknown bool
}

func (m *mailCollector) finding(severity, protocol, detail string) {
	m.result.Findings = append(m.result.Findings, MailFinding{
		Severity: severity, Protocol: protocol, Detail: detail,
	})
}

func (m *mailCollector) record(protocol, key, value string) {
	m.result.Records = append(m.result.Records, MailRecord{
		Protocol: protocol, Key: key, Value: value,
	})
}

// noteLookupError marks the collection partial when a resolver lookup
// failed for a reason other than absence: an outage must never pass
// as a clean mail posture snapshot.
func (m *mailCollector) noteLookupError(err error) {
	if err == nil || isAbsence(err) {
		return
	}
	m.result.Partial = true
}

// RunMail probes SPF (with the RFC 7208 lookup walk), DMARC (with the
// org-domain walk-up), 20 DKIM selectors, the MTA-STS DNS record,
// TLS-RPT, and BIMI, then computes the spoofability verdict.
func RunMail(ctx context.Context, resolver Resolver, target string) (MailResult, error) {
	collector := &mailCollector{}
	collector.runSPF(ctx, resolver, target)
	collector.runDMARC(ctx, resolver, target)
	collector.runDKIM(ctx, resolver, target)
	collector.runTLSRPT(ctx, resolver, target)
	collector.runBIMI(ctx, resolver, target)
	if err := collector.runMTASTS(ctx, resolver, target); err != nil {
		return collector.result, fmt.Errorf("mta-sts: %w", err)
	}
	collector.verdict(target)
	return collector.result, nil
}

func (m *mailCollector) runSPF(ctx context.Context, resolver Resolver, target string) {
	lookups := 0
	record, expanded, err := spfRecord(ctx, resolver, target, &lookups)
	if err != nil {
		if isAbsence(err) {
			m.finding("high", "spf", "no SPF record published; sender domain is unprotected")
			return
		}
		if !errors.Is(err, errSPFLookupCap) {
			m.noteLookupError(err)
		}
		m.finding("warn", "spf", err.Error())
		// Transport failure, never evidence: the verdict stays silent
		// about spoofability rather than flipping the flag on absence
		// of observation.
		m.spfUnknown = true
		return
	}
	if record == "" {
		m.finding("high", "spf", "no SPF record published; sender domain is unprotected")
		return
	}
	m.record("spf", "record", expanded)
	switch spfAllQualifier(record) {
	case spfAllFail:
		m.record("spf", "policy", "strict")
	case spfAllNeutral:
		// RFC 7208: the neutral qualifier is an explicit no-assertion;
		// the domain is spoofable, never a strict policy.
		m.record("spf", "policy", "neutral")
		m.finding("medium", "spf", "SPF ends with neutral all; the domain makes no assertion")
	case spfAllSoft:
		m.record("spf", "policy", "soft")
		m.finding("medium", "spf", "SPF ends with soft all; spoofing is possible")
	case spfAllPass:
		m.record("spf", "policy", "permissive")
		m.finding("high", "spf", "SPF ends with permissive all; spoofing is possible")
	}
}

// spfAllQualifier returns the qualifier of the top-level record's own
// last all mechanism, or the empty qualifier when the record publishes
// no all. Qualifiers inside inlined include mechanisms belong to the
// include's record, not to the record that references it, so only the
// unexpanded record decides spoofability.
func spfAllQualifier(record string) byte {
	qualifier := byte(0)
	for _, field := range strings.Fields(record) {
		switch field {
		case "all":
			qualifier = '+'
		case "-all", "~all", "+all", "?all":
			qualifier = field[0]
		}
	}
	return qualifier
}

// SPF all-mechanism qualifiers (RFC 7208 section 5).
const (
	spfAllPass    = '+'
	spfAllFail    = '-'
	spfAllSoft    = '~'
	spfAllNeutral = '?'
)

// spfRecord returns the top-level record unexpanded plus its flattened
// form with include and redirect mechanisms inlined under the RFC 7208
// cap. The verdict keys on the unexpanded record; the flattened form is
// the stored inventory value.
func spfRecord(ctx context.Context, resolver Resolver, owner string, lookups *int) (string, string, error) {
	txt, err := resolver.LookupTXT(ctx, owner)
	if err != nil {
		return "", "", fmt.Errorf("txt %s: %w", owner, err)
	}
	for _, entry := range txt {
		entry = strings.TrimSpace(entry)
		if hasVersionPrefix(entry, spfVersionPrefix) {
			expanded, err := expandSPF(ctx, resolver, entry, lookups)
			return entry, expanded, err
		}
	}
	return "", "", nil
}

func expandSPF(ctx context.Context, resolver Resolver, record string, lookups *int) (string, error) {
	fields := strings.Fields(record)
	expanded := make([]string, 0, len(fields))
	for _, field := range fields {
		switch {
		case strings.HasPrefix(field, "include:"):
			if !spendLookup(lookups) {
				return record, errSPFLookupCap
			}
			_, included, err := spfRecord(ctx, resolver, strings.TrimPrefix(field, "include:"), lookups)
			if err != nil {
				return record, err
			}
			// Keep the mechanism visible and inline the inner record's
			// mechanisms after it, minus its version tag.
			expanded = append(expanded, field)
			expanded = append(expanded, spfMechanisms(included)...)
		case strings.HasPrefix(field, "redirect="):
			if !spendLookup(lookups) {
				return record, errSPFLookupCap
			}
			_, redirected, err := spfRecord(ctx, resolver, strings.TrimPrefix(field, "redirect="), lookups)
			if err != nil {
				return record, err
			}
			expanded = append(expanded, field)
			expanded = append(expanded, spfMechanisms(redirected)...)
		default:
			// a, mx, ptr, and exists mechanisms also spend the lookup
			// budget (RFC 7208 section 4.6.4).
			if lookupMechanism(field) && !spendLookup(lookups) {
				return record, errSPFLookupCap
			}
			expanded = append(expanded, field)
		}
	}
	return strings.Join(expanded, " "), nil
}

// lookupMechanism reports whether an SPF mechanism costs a DNS lookup
// under RFC 7208 section 4.6.4: a, mx, ptr, and exists.
func lookupMechanism(field string) bool {
	mechanism := strings.TrimLeft(field, "+-~?")
	if strings.HasPrefix(mechanism, "exists:") {
		return true
	}
	name, _, _ := strings.Cut(mechanism, ":")
	name, _, _ = strings.Cut(name, "/")
	switch name {
	case "a", "mx", "ptr":
		return true
	}
	return false
}

// spfMechanisms strips the version tag from an SPF record, returning
// its mechanisms for inlining.
func spfMechanisms(record string) []string {
	fields := strings.Fields(record)
	if len(fields) > 0 && fields[0] == spfVersionPrefix {
		return fields[1:]
	}
	return fields
}

func spendLookup(budget *int) bool {
	*budget++
	return *budget <= spfMaxDNSLookups
}

func (m *mailCollector) runDMARC(ctx context.Context, resolver Resolver, target string) {
	owner := dmarcOwnerPrefix + "." + target
	policy := m.dmarcRecord(ctx, resolver, owner, target, 0)
	if policy == "" {
		m.finding("high", "dmarc", "no DMARC record found on "+target)
		return
	}
	m.record("dmarc", "record", policy)
	if policyTag(policy, "p") == "none" {
		m.finding("medium", "dmarc", "DMARC policy is p=none; failures are monitored, not rejected")
	}
}

// dmarcRecord walks up the org-domain under the 5-level cap.
func (m *mailCollector) dmarcRecord(ctx context.Context, resolver Resolver, owner, target string, depth int) string {
	if depth > dmarcMaxWalkUpLevels {
		return ""
	}
	txt, err := resolver.LookupTXT(ctx, owner)
	if err == nil {
		for _, entry := range txt {
			if hasVersionPrefix(entry, dmarcVersionPrefix) {
				return strings.TrimSpace(entry)
			}
		}
	} else {
		m.noteLookupError(err)
	}
	// Org-domain walk-up: strip the leftmost label and retry. The
	// walk stops once nothing below the public suffix remains - a
	// TLD-level _dmarc answer would be public DNS noise, never the
	// target's record.
	next := target
	idx := strings.Index(next, ".")
	if idx <= 0 {
		return ""
	}
	orgDomain := next[idx+1:]
	if !strings.Contains(orgDomain, ".") {
		return ""
	}
	return m.dmarcRecord(ctx, resolver, dmarcOwnerPrefix+"."+orgDomain, orgDomain, depth+1)
}

func policyTag(record, tag string) string {
	for _, field := range strings.Fields(record) {
		parts := strings.SplitN(field, "=", 2)
		if len(parts) == 2 && strings.EqualFold(parts[0], tag) {
			return parts[1]
		}
	}
	return ""
}

func (m *mailCollector) runDKIM(ctx context.Context, resolver Resolver, target string) {
	found := 0
	for _, selector := range dkimSelectors {
		owner := selector + "._domainkey." + target
		txt, err := resolver.LookupTXT(ctx, owner)
		if err != nil {
			m.noteLookupError(err)
			continue
		}
		if len(txt) == 0 {
			continue
		}
		found++
		m.record("dkim", selector, txt[0])
	}
	if found == 0 {
		m.finding("info", "dkim", "no DKIM selector found among the "+fmt.Sprint(len(dkimSelectors))+" common probes")
	}
}

func (m *mailCollector) runTLSRPT(ctx context.Context, resolver Resolver, target string) {
	txt, err := resolver.LookupTXT(ctx, tlsRPToOwnerPrefix+"."+target)
	if err != nil {
		m.noteLookupError(err)
	}
	if len(txt) == 0 {
		m.record("tlsrpt", "present", "false")
		return
	}
	for _, entry := range txt {
		if hasVersionPrefix(entry, tlsRPTVersionPrefix) {
			m.record("tlsrpt", "record", strings.TrimSpace(entry))
			m.record("tlsrpt", "present", "true")
			return
		}
	}
	m.record("tlsrpt", "present", "false")
}

func (m *mailCollector) runBIMI(ctx context.Context, resolver Resolver, target string) {
	txt, err := resolver.LookupTXT(ctx, bimiOwnerPrefix+"."+target)
	if err != nil {
		m.noteLookupError(err)
	}
	if len(txt) == 0 {
		m.record("bimi", "present", "false")
		return
	}
	for _, entry := range txt {
		if hasVersionPrefix(entry, bimiVersionPrefix) {
			m.record("bimi", "record", strings.TrimSpace(entry))
			m.record("bimi", "present", "true")
			return
		}
	}
	m.record("bimi", "present", "false")
}

// runMTASTS probes the MTA-STS DNS record; the well-known policy GET
// is not part of this flow.
func (m *mailCollector) runMTASTS(ctx context.Context, resolver Resolver, target string) error {
	txt, err := resolver.LookupTXT(ctx, mtaSTSOwnerPrefix+"."+target)
	if err == nil {
		for _, entry := range txt {
			if hasVersionPrefix(entry, mtaSTSVersionPrefix) {
				m.record("mta-sts", "dns", strings.TrimSpace(entry))
				break
			}
		}
	} else {
		m.noteLookupError(err)
	}
	if m.hasRecord("mta-sts", "dns") {
		return nil
	}
	// No DNS record: the well-known policy may still exist; record its
	// absence without error (fail-soft). The policy GET is not performed:
	// this flow is DNS-only.
	m.record("mta-sts", "present", "false")
	return nil
}

func (m *mailCollector) hasRecord(protocol, key string) bool {
	for _, record := range m.result.Records {
		if record.Protocol == protocol && record.Key == key {
			return true
		}
	}
	return false
}

func (m *mailCollector) verdict(target string) {
	if m.spfUnknown {
		// No policy observed: fail soft. The warn finding already
		// carries the transport failure; spoofability is unknown, not
		// true.
		m.finding("info", "verdict", target+" SPF policy could not be determined")
		return
	}
	policy := m.recordValue("spf", "policy")
	if policy == "strict" {
		m.finding("info", "verdict", fmt.Sprintf("%s is not spoofable via SPF", target))
		return
	}
	m.result.Spoofable = true
	m.finding("high", "verdict", target+" is spoofable: no strict SPF")
}

func (m *mailCollector) recordValue(protocol, key string) string {
	for _, record := range m.result.Records {
		if record.Protocol == protocol && record.Key == key {
			return record.Value
		}
	}
	return ""
}

// hasVersionPrefix reports whether a record starts with the version
// tag. Version tag values are case-insensitive in every protocol this
// pass reads (RFC 7208, RFC 7489, RFC 8460, RFC 9083), and live
// records commonly ship uppercase (v=DMARC1, v=STSv1).
func hasVersionPrefix(record, version string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(record)), version)
}
