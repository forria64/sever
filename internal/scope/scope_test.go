package scope

import (
	"net/netip"
	"strings"
	"testing"
)

func TestParseApexDefault(t *testing.T) {
	matcher, err := Parse(nil, nil, "example.com")
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(matcher.Entries()) != 0 {
		t.Fatal("apex default must carry no entries")
	}
	for _, host := range []string{
		"example.com", "EXAMPLE.com", "shop.example.com", "example.com.",
		" deep.shop.example.com ",
	} {
		if !matcher.MatchesHost(host) {
			t.Fatalf("apex default must match %q", host)
		}
	}
	for _, host := range []string{
		"other.org", "notexample.com", "shop.notexample.com", "",
	} {
		if matcher.MatchesHost(host) {
			t.Fatalf("apex default must reject %q", host)
		}
	}
}

func TestParseExactEntries(t *testing.T) {
	matcher, err := Parse([]string{"merchant.example.com", "ops.example.com"}, nil, "example.com")
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if !matcher.MatchesHost("merchant.example.com") || !matcher.MatchesHost("OPS.example.com") {
		t.Fatal("exact entries must match case-insensitively")
	}
	// An explicit include list must name the apex as an exact entry to
	// touch it.
	if matcher.MatchesHost("example.com") {
		t.Fatal("explicit include omitting the apex must reject the apex")
	}
	// An unlisted sibling stays out of scope even though it shares the apex.
	if matcher.MatchesHost("blog.example.com") {
		t.Fatal("unlisted subdomain must not match")
	}
	if matcher.MatchesHost("merchant.example.org") {
		t.Fatal("same-looking name under another TLD must not match")
	}
	withApex, err := Parse(
		[]string{"example.com", "merchant.example.com"}, nil, "example.com")
	if err != nil {
		t.Fatalf("Parse with explicit apex: %v", err)
	}
	if !withApex.MatchesHost("example.com") {
		t.Fatal("explicit apex include must match the apex")
	}
}

func TestParseWildcardEntries(t *testing.T) {
	matcher, err := Parse([]string{"*.example.com"}, nil, "example.com")
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	for _, host := range []string{"shop.example.com", "deep.sub.example.com"} {
		if !matcher.MatchesHost(host) {
			t.Fatalf("wildcard must match %q", host)
		}
	}
	// A wildcard pattern covers subdomains only, never the apex.
	if matcher.MatchesHost("example.com") {
		t.Fatal("wildcard include must not match the apex")
	}
	if matcher.MatchesHost("notexample.com") {
		t.Fatal("wildcard must not cross apex boundary")
	}
}

func TestParseNestedWildcard(t *testing.T) {
	matcher, err := Parse([]string{"*.sub.example.com"}, nil, "example.com")
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if !matcher.MatchesHost("api.sub.example.com") {
		t.Fatal("nested wildcard must match below its own suffix")
	}
	if matcher.MatchesHost("other.example.com") {
		t.Fatal("nested wildcard must not reach sibling branches")
	}
	if matcher.MatchesHost("sub.example.com") {
		t.Fatal("nested wildcard must not match its own suffix as a host")
	}
}

func TestParseCIDREntries(t *testing.T) {
	matcher, err := Parse([]string{"192.0.2.0/24"}, nil, "example.com")
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if !matcher.MatchesIP(netip.MustParseAddr("192.0.2.55")) {
		t.Fatal("CIDR entry must contain its addresses")
	}
	if matcher.MatchesIP(netip.MustParseAddr("198.51.100.55")) {
		t.Fatal("CIDR entry must not contain foreign addresses")
	}
	// IPv4-in-IPv6 encodings evaluate the same as the unmapped form.
	if !matcher.MatchesIP(netip.MustParseAddr("::ffff:192.0.2.55")) {
		t.Fatal("4-in-6 encoding must match the CIDR")
	}
	// Hostname scope stays CIDR-blind: a CIDR-only allowlist rejects
	// every hostname, apex included.
	if matcher.MatchesHost("anything.example.com") {
		t.Fatal("CIDR entry must not widen hostname scope")
	}
	if matcher.MatchesHost("example.com") {
		t.Fatal("CIDR-only allowlist must not match the apex")
	}
}

// TestParseExcludes pins the carve-out semantics: an exclusion removes
// a host or a wildcard branch from scope no matter which include rule
// would have covered it, exclusion wins over inclusion, and excludes
// only are the default minus the holes.
func TestParseExcludes(t *testing.T) {
	// Exclude from the apex default: everything stays except the holes.
	matcher, err := Parse(nil, []string{"blog.example.com", "*.staging.example.com"}, "example.com")
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if matcher.MatchesHost("blog.example.com") {
		t.Fatal("excluded host must not match")
	}
	if matcher.MatchesHost("api.staging.example.com") {
		t.Fatal("excluded wildcard branch must not match")
	}
	// The bare suffix host follows the default: a wildcard exclude
	// covers subdomains only, mirroring include wildcard semantics.
	if !matcher.MatchesHost("staging.example.com") {
		t.Fatal("wildcard exclude must not cover its own suffix host")
	}
	if !matcher.MatchesHost("shop.example.com") {
		t.Fatal("non-excluded sibling must stay in scope")
	}
	if !matcher.MatchesHost("example.com") {
		t.Fatal("apex must stay in scope")
	}

	// Exclusion wins over inclusion: include the wildcard, exclude the
	// hole.
	matcher, err = Parse(
		[]string{"*.example.com"},
		[]string{"blog.example.com", "*.staging.example.com"},
		"example.com")
	if err != nil {
		t.Fatalf("Parse with both lists: %v", err)
	}
	if matcher.MatchesHost("blog.example.com") ||
		matcher.MatchesHost("x.staging.example.com") {
		t.Fatal("exclusion must beat inclusion")
	}
	if !matcher.MatchesHost("shop.example.com") {
		t.Fatal("wildcard include must still cover the rest")
	}

	// Case-insensitivity: an exclude matches regardless of case.
	matcher, err = Parse(nil, []string{"BLOG.example.com"}, "example.com")
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if matcher.MatchesHost("blog.example.com") {
		t.Fatal("exclude must match case-insensitively")
	}
}

// TestParseExcludeOutsideApex pins the asymmetric validation: includes
// must sit under the apex, excludes may name anything because they can
// only shrink touching - an out-of-apex exclude is accepted and simply
// never matches a host sever would touch.
func TestParseExcludeOutsideApex(t *testing.T) {
	matcher, err := Parse(nil, []string{"*.formsvendor.com", "saas.other.org"}, "example.com")
	if err != nil {
		t.Fatalf("out-of-apex excludes must be accepted: %v", err)
	}
	// The apex default survives untouched: an out-of-apex exclude can
	// never match a host sever would touch, so it neither widens nor
	// shrinks in-apex scope.
	if !matcher.MatchesHost("forms.example.com") || !matcher.MatchesHost("shop.example.com") {
		t.Fatal("out-of-apex excludes must not alter in-apex scope")
	}
}

// TestParseExcludeApexRefused pins the fail-safe: excluding the probe
// apex would disable the run's own DNS sweep and baselines, so Parse
// rejects it by name - including the wildcard form, which would
// quietly gut every subdomain.
func TestParseExcludeApexRefused(t *testing.T) {
	if _, err := Parse(nil, []string{"example.com"}, "example.com"); err == nil {
		t.Fatal("excluding the apex must fail")
	}
	if _, err := Parse(nil, []string{"EXAMPLE.com."}, "example.com"); err == nil {
		t.Fatal("excluding the apex must fail after normalization")
	}
	if _, err := Parse(nil, []string{"*.example.com"}, "example.com"); err == nil {
		t.Fatal("a wildcard exclude naming the apex must fail like the bare form")
	}
}

// TestParseExcludeCIDR pins the IP-side exclusion: an exclude range
// removes addresses from MatchesIP even when an include range covers
// them, and ExcludesIP stays independent for the host-derived path.
func TestParseExcludeCIDR(t *testing.T) {
	matcher, err := Parse(
		[]string{"192.0.2.0/24"},
		[]string{"192.0.2.128/25"},
		"example.com")
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if !matcher.MatchesIP(netip.MustParseAddr("192.0.2.10")) {
		t.Fatal("include range must cover the non-excluded half")
	}
	if matcher.MatchesIP(netip.MustParseAddr("192.0.2.200")) {
		t.Fatal("exclude range must carve out of the include range")
	}
	if !matcher.ExcludesIP(netip.MustParseAddr("192.0.2.200")) {
		t.Fatal("ExcludesIP must report the carved range")
	}
	if matcher.MatchesIP(netip.MustParseAddr("::ffff:192.0.2.200")) {
		t.Fatal("4-in-6 encoding must honor the exclusion")
	}
	if !matcher.ExcludesIPs([]netip.Addr{netip.MustParseAddr("192.0.2.200")}) {
		t.Fatal("ExcludesIPs must report an address inside an exclude range")
	}
	if matcher.ExcludesIPs([]netip.Addr{netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("198.51.100.1")}) {
		t.Fatal("ExcludesIPs must stay false when no address is excluded")
	}
	if matcher.ExcludesIPs(nil) {
		t.Fatal("no resolved addresses means no exclusion")
	}
}

// TestParseDuplicateEntries pins the store-safety contract: a repeated
// entry within one mode dedups to one store row (matching is unchanged),
// and one text claimed by both modes is refused because exclusion would
// silently win.
func TestParseDuplicateEntries(t *testing.T) {
	matcher, err := Parse(
		[]string{"shop.example.com", "shop.example.com", "192.0.2.0/24", "192.0.2.0/24"},
		[]string{"blog.example.com", "blog.example.com"},
		"example.com")
	if err != nil {
		t.Fatalf("Parse with duplicates: %v", err)
	}
	entries := matcher.Entries()
	if len(entries) != 3 {
		t.Fatalf("duplicate entries must collapse to one row each: %+v", entries)
	}
	if !matcher.MatchesHost("shop.example.com") || matcher.MatchesHost("blog.example.com") {
		t.Fatal("deduplication must not change matching")
	}
	if _, err = Parse([]string{"shop.example.com"}, []string{"shop.example.com"}, "example.com"); err == nil {
		t.Fatal("one text in both modes must fail")
	}
	if _, err = Parse([]string{"*.example.com"}, []string{"*.example.com"}, "example.com"); err == nil {
		t.Fatal("one wildcard in both modes must fail")
	}
}

func TestParseRejectsInvalidEntries(t *testing.T) {
	cases := []struct {
		name    string
		entries []string
	}{
		{"empty string", []string{""}},
		{"outside apex", []string{"merchant.other.org"}},
		{"outside apex wildcard", []string{"*.other.org"}},
		{"malformed cidr", []string{"192.0.2.999/24"}},
		{"path in hostname", []string{"example.com/admin"}},
		{"port in hostname", []string{"example.com:8080"}},
		{"adjacent dots", []string{"bad..example.com"}},
		{"bare wildcard", []string{"*"}},
	}
	for _, tc := range cases {
		if _, err := Parse(tc.entries, nil, "example.com"); err == nil {
			t.Fatalf("%s: Parse must fail for %q", tc.name, tc.entries)
		}
	}
	if _, err := Parse(nil, nil, ""); err == nil {
		t.Fatal("empty apex must fail")
	}
}

func TestParseTrailingDotEntry(t *testing.T) {
	matcher, err := Parse([]string{"shop.example.com."}, nil, "example.com")
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if !matcher.MatchesHost("shop.example.com") {
		t.Fatal("trailing dot on the entry must normalize away")
	}
	if got := matcher.Entries(); len(got) != 1 || got[0].Text != "shop.example.com" || got[0].Kind != KindExact {
		t.Fatalf("entries wrong: %+v", got)
	}
}

func TestEntryKinds(t *testing.T) {
	matcher, err := Parse(
		[]string{"a.example.com", "*.example.com", "192.0.2.0/24"},
		[]string{"b.example.com", "*.staging.example.com", "198.51.100.0/24"},
		"example.com")
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	kinds := matcher.Entries()
	if len(kinds) != 6 ||
		kinds[0].Kind != KindExact || kinds[0].Mode != ModeInclude ||
		kinds[1].Kind != KindWildcard || kinds[1].Mode != ModeInclude ||
		kinds[2].Kind != KindCIDR || kinds[2].Mode != ModeInclude ||
		kinds[3].Kind != KindExact || kinds[3].Mode != ModeExclude ||
		kinds[4].Kind != KindWildcard || kinds[4].Mode != ModeExclude ||
		kinds[5].Kind != KindCIDR || kinds[5].Mode != ModeExclude {
		t.Fatalf("kinds and modes wrong: %+v", kinds)
	}
}

func TestMatcherZeroValueMatchesNothing(t *testing.T) {
	var matcher Matcher
	if matcher.MatchesHost("example.com") {
		t.Fatal("zero matcher must reject every host")
	}
	if matcher.MatchesIP(netip.MustParseAddr("192.0.2.1")) {
		t.Fatal("zero matcher must reject every address")
	}
}

func TestValidateHostnameShapeUnicode(t *testing.T) {
	if err := validateHostnameShape("shön.example.com", "shön.example.com"); err == nil {
		t.Fatal("non-ASCII hostname must fail shape validation")
	}
	if !strings.Contains(validateHostnameShape("", "x").Error(), "not a hostname") {
		t.Fatal("empty hostname error must name the failure")
	}
}

// TestCoversZoneSynthesizedChild pins the catch-all zone gate: a zone
// is a candidate only when a synthesized probe name under it would be
// in scope, so an excluded wildcard branch and a zone outside a
// narrow include never see probes while the apex default keeps every
// zone baselinable.
func TestCoversZoneSynthesizedChild(t *testing.T) {
	defaultScope, err := Parse(nil, nil, "example.com")
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	for _, zone := range []string{"example.com", "api.example.com"} {
		if !defaultScope.CoversZone(zone) {
			t.Fatalf("apex default must cover zone %q", zone)
		}
	}

	excludedBranch, err := Parse(nil, []string{"*.api.example.com"}, "example.com")
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if excludedBranch.CoversZone("api.example.com") {
		t.Fatal("excluded wildcard branch must not be a zone candidate")
	}
	if !excludedBranch.CoversZone("example.com") {
		t.Fatal("an excluded branch must not carve the apex zone itself")
	}

	narrow, err := Parse([]string{"shop.example.com"}, nil, "example.com")
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if narrow.CoversZone("example.com") {
		t.Fatal("narrow include must not admit the apex zone")
	}
	// The included exact name has no zone of its own: zone candidacy
	// follows synthesized children, and a child of shop.example.com
	// matches the exact entry only at equality, so no zone passes.
	// A wildcard include is the shape that admits a subdomain zone.
	if narrow.CoversZone("shop.example.com") {
		t.Fatal("exact include must not admit its own zone")
	}
	wildcardInclude, err := Parse([]string{"*.shop.example.com"}, nil, "example.com")
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if !wildcardInclude.CoversZone("shop.example.com") {
		t.Fatal("wildcard include must admit its subdomain zone")
	}

	var zero Matcher
	if zero.CoversZone("example.com") {
		t.Fatal("zero matcher must cover no zone")
	}
}
