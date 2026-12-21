// Package scope evaluates run-input scope allowlists: which hostnames
// and addresses of the probed target the run may touch. The matcher is
// pure - no store, no fetch, no config imports - so policy layers
// consume it as an input and the composition root validates entries
// before anything touches the wire.
//
// The model is include-plus-exclude: includes restrict the default
// (the apex and all its subdomains), excludes carve holes out of
// whatever remains, and an exclusion always wins over an inclusion.
// Includes must belong to the apex because they can only widen
// touching; excludes accept any shape because they can only shrink
// it, so an out-of-apex exclude (a third-party SaaS pattern, say) is
// accepted and simply never matches anything sever would touch.
package scope

import (
	"fmt"
	"net/netip"
	"strings"
)

// Scope entry kinds, as the store records them.
type Kind string

const (
	KindExact    Kind = "exact"
	KindWildcard Kind = "wildcard"
	KindCIDR     Kind = "cidr"
)

// Scope entry modes, as the store records them.
type Mode string

const (
	ModeInclude Mode = "include"
	ModeExclude Mode = "exclude"
)

// Entry is one parsed scope element: the normalized text, its kind,
// and its mode.
type Entry struct {
	Text string
	Kind Kind
	Mode Mode
}

// Matcher evaluates hostnames and addresses against one run's
// allowlist. Build it with Parse; the zero value matches nothing, so
// code paths that skip scope construction must use the apex default
// explicitly.
type Matcher struct {
	apex string
	// includes
	exact      map[string]bool
	wildcards  []string
	cidrs      []netip.Prefix
	apexScoped bool
	// excludes: hostnames, wildcard suffixes, and CIDR ranges that
	// always lose, regardless of the include side.
	excludeExact     map[string]bool
	excludeWildcards []string
	excludeCIDRs     []netip.Prefix
	entries          []Entry
}

// Parse builds a matcher for the allowlist under apex. Empty include
// and exclude lists mean the apex default: the apex and all its
// subdomains, which is the pre-scope behavior. A non-empty include list
// replaces that default: only matching hosts are in scope, and the apex
// is touched only when an exact include entry names it. Include entries must
// belong to the apex (exact names and *.wildcard patterns) or be CIDR
// ranges; exclude entries may be any hostname, wildcard, or CIDR.
// An include entry outside the apex, a malformed entry, or an exclude
// naming the apex itself fails with the offending entry named.
func Parse(includes, excludes []string, apex string) (Matcher, error) {
	m := Matcher{
		apex:         strings.ToLower(strings.TrimSpace(apex)),
		exact:        map[string]bool{},
		excludeExact: map[string]bool{},
	}
	if m.apex == "" {
		return Matcher{}, fmt.Errorf("scope apex is empty")
	}
	if len(includes) == 0 {
		m.apexScoped = true
	}
	for _, entry := range includes {
		if err := m.addEntry(entry, ModeInclude, true); err != nil {
			return Matcher{}, err
		}
	}
	for _, entry := range excludes {
		cleaned := normalizeEntry(entry)
		if cleaned == m.apex || cleaned == "*."+m.apex {
			return Matcher{}, fmt.Errorf(
				"scope exclude %q names the apex itself; the run's own DNS sweep and baselines must stay lawful", entry)
		}
		if err := m.addEntry(entry, ModeExclude, false); err != nil {
			return Matcher{}, err
		}
	}
	return m, nil
}

// normalizeEntry lowercases, trims, and strips the trailing dot.
func normalizeEntry(entry string) string {
	cleaned := strings.ToLower(strings.TrimSpace(entry))
	return strings.TrimSuffix(cleaned, ".")
}

// addEntry parses and stores one entry. withApexRestriction enforces
// the apex boundary for includes; excludes accept any host. A repeated
// entry within one mode is deduplicated, and one text claiming both
// modes is refused: the exclude would win silently and the store's
// entry primary key cannot hold both.
func (m *Matcher) addEntry(entry string, mode Mode, withApexRestriction bool) error {
	cleaned := normalizeEntry(entry)
	if cleaned == "" {
		return fmt.Errorf("scope entry is empty")
	}
	for _, existing := range m.entries {
		if existing.Text != cleaned || existing.Mode == mode {
			continue
		}
		return fmt.Errorf(
			"scope entry %q appears as both include and exclude; exclusion would silently win", entry)
	}
	if strings.Contains(cleaned, "/") {
		prefix, err := netip.ParsePrefix(cleaned)
		if err != nil {
			return fmt.Errorf("scope entry %q is not a valid CIDR range: %w", entry, err)
		}
		prefix = prefix.Masked()
		if mode == ModeExclude {
			m.excludeCIDRs = append(m.excludeCIDRs, prefix)
		} else {
			m.cidrs = append(m.cidrs, prefix)
		}
		m.entries = m.appendEntry(Entry{Text: cleaned, Kind: KindCIDR, Mode: mode})
		return nil
	}
	kind, value, err := parseHostnameEntry(cleaned, entry, m.apex, withApexRestriction)
	if err != nil {
		return err
	}
	if mode == ModeExclude {
		if kind == KindWildcard {
			m.excludeWildcards = append(m.excludeWildcards, value)
		} else {
			m.excludeExact[value] = true
		}
	} else {
		if kind == KindWildcard {
			m.wildcards = append(m.wildcards, value)
		} else {
			m.exact[value] = true
		}
	}
	m.entries = m.appendEntry(Entry{Text: cleaned, Kind: kind, Mode: mode})
	return nil
}

// appendEntry adds one parsed entry to the entries slice unless the
// same text and mode already exist; a duplicate include or exclude
// still configures matching (the maps are sets) without producing a
// second identical store row.
func (m *Matcher) appendEntry(candidate Entry) []Entry {
	for _, existing := range m.entries {
		if existing.Text == candidate.Text && existing.Mode == candidate.Mode {
			return m.entries
		}
	}
	return append(m.entries, candidate)
}

// parseHostnameEntry validates one non-CIDR entry and returns its kind
// plus the matching value: the exact hostname or the wildcard suffix.
// withApexRestriction enforces the apex boundary; excludes skip it.
func parseHostnameEntry(cleaned, original, apex string, withApexRestriction bool) (Kind, string, error) {
	if strings.HasPrefix(cleaned, "*.") {
		suffix := cleaned[2:]
		if err := validateHostnameShape(suffix, original); err != nil {
			return "", "", err
		}
		if withApexRestriction && suffix != apex && !strings.HasSuffix(suffix, "."+apex) {
			return "", "", fmt.Errorf("scope entry %q is outside the apex %s", original, apex)
		}
		return KindWildcard, suffix, nil
	}
	if err := validateHostnameShape(cleaned, original); err != nil {
		return "", "", err
	}
	if withApexRestriction && cleaned != apex && !strings.HasSuffix(cleaned, "."+apex) {
		return "", "", fmt.Errorf("scope entry %q is outside the apex %s", original, apex)
	}
	return KindExact, cleaned, nil
}

// validateHostnameShape rejects anything that is not a bare hostname:
// spaces, paths, schemes, ports, empty labels (leading, trailing, or
// doubled dots), hyphens at label edges, labels longer than 63
// characters, or names longer than 253 characters. The original entry
// text rides the error, not the cleaned form.
func validateHostnameShape(hostname, original string) error {
	if hostname == "" || strings.Contains(hostname, "..") ||
		strings.HasPrefix(hostname, ".") || strings.HasSuffix(hostname, ".") {
		return fmt.Errorf("scope entry %q is not a hostname", original)
	}
	if len(hostname) > 253 {
		return fmt.Errorf("scope entry %q is longer than 253 characters", original)
	}
	for _, label := range strings.Split(hostname, ".") {
		if len(label) > 63 {
			return fmt.Errorf("scope entry %q has a label longer than 63 characters", original)
		}
		if strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return fmt.Errorf("scope entry %q has a label with an edge hyphen", original)
		}
	}
	for _, r := range hostname {
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' && r != '.' {
			return fmt.Errorf("scope entry %q is not a hostname", original)
		}
	}
	return nil
}

// excludedHost reports whether the normalized hostname sits on the
// exclude side: an exact match or any wildcard suffix match.
func (m Matcher) excludedHost(host string) bool {
	if m.excludeExact[host] {
		return true
	}
	for _, suffix := range m.excludeWildcards {
		if strings.HasSuffix(host, "."+suffix) {
			return true
		}
	}
	return false
}

// MatchesHost reports whether the hostname is in scope. Exclusion wins
// over inclusion. Empty include lists give the apex default (apex and
// subdomains); explicit includes match only their entries and wildcard
// subdomains, so the apex needs an exact entry of its own. Excludes
// naming the apex fail at Parse.
func (m Matcher) MatchesHost(hostname string) bool {
	host := strings.ToLower(strings.TrimSpace(hostname))
	host = strings.TrimSuffix(host, ".")
	if host == "" {
		return false
	}
	if m.excludedHost(host) {
		return false
	}
	if m.apexScoped {
		return host == m.apex || strings.HasSuffix(host, "."+m.apex)
	}
	if m.exact[host] {
		return true
	}
	for _, suffix := range m.wildcards {
		if strings.HasSuffix(host, "."+suffix) {
			return true
		}
	}
	return false
}

// MatchesIP reports whether the address falls inside a CIDR include
// and outside every CIDR exclude. Hostname-scoped allowlists
// contribute nothing here: an address is nmap-eligible through the
// host decision that resolved to it, and callers pair that path with
// ExcludesIP so an excluded range stays untouched.
func (m Matcher) MatchesIP(addr netip.Addr) bool {
	if addr.Is4In6() {
		addr = addr.Unmap()
	}
	if m.ExcludesIP(addr) {
		return false
	}
	for _, prefix := range m.cidrs {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

// ExcludesIP reports whether the address falls inside a CIDR exclude.
func (m Matcher) ExcludesIP(addr netip.Addr) bool {
	if addr.Is4In6() {
		addr = addr.Unmap()
	}
	for _, prefix := range m.excludeCIDRs {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

// ExcludesIPs reports whether any resolved address falls inside a
// CIDR exclude. No CIDR excludes means false.
func (m Matcher) ExcludesIPs(addrs []netip.Addr) bool {
	for _, addr := range addrs {
		if m.ExcludesIP(addr) {
			return true
		}
	}
	return false
}

// zoneProbeLabel is the synthesized child label the zone gate checks:
// a zone is a candidate for the catch-all baseliner only when a
// synthesized probe name under it would be in scope.
const zoneProbeLabel = "zone-probe"

// CoversZone reports whether synthesized probe names under the zone
// may be sent. Zone candidacy follows a synthesized child instead of
// the zone host itself: an excluded wildcard branch and a zone outside
// a narrow include never see probes, while the apex default keeps every
// zone baselinable.
func (m Matcher) CoversZone(zone string) bool {
	zone = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(zone), "."))
	if zone == "" {
		return false
	}
	return m.MatchesHost(zoneProbeLabel + "." + zone)
}

// Entries returns the parsed entries in input order, for the store's
// scope table.
func (m Matcher) Entries() []Entry {
	out := make([]Entry, len(m.entries))
	copy(out, m.entries)
	return out
}
