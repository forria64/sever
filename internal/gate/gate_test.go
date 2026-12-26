package gate

import (
	"net/netip"
	"testing"

	"github.com/forria64/sever/internal/config"
	"github.com/forria64/sever/internal/signatures"
)

func attribution() []signatures.AttributionEntry {
	cloudflare, _ := netip.ParsePrefix("104.16.0.0/13")
	return []signatures.AttributionEntry{
		{
			Name:           "GitHub Pages",
			CNAMESuffix:    "github.io",
			Fingerprints:   []string{"There isn't a GitHub Pages site here."},
			Classification: signatures.ClassificationPlatform,
			Viability:      signatures.ViabilityViable,
		},
		{
			Name:           "Cloudflare",
			IPCIDRs:        []netip.Prefix{cloudflare.Masked()},
			Classification: signatures.ClassificationProxy,
		},
		{
			Name:           "Azure",
			CNAMESuffix:    "azurewebsites.net",
			Fingerprints:   []string{"404 Web Site not found."},
			NXDomain:       true,
			Classification: signatures.ClassificationPlatform,
			Viability:      signatures.ViabilityViable,
		},
	}
}

func classifier() *Classifier {
	return NewClassifier(attribution())
}

// decisionOf asserts the discriminating full decision. The NX-dangling
// and NX-without-fact shapes share a "cname" prefix, so only the exact
// signal separates a regression between them.
func decisionOf(t *testing.T, got, want Decision) {
	t.Helper()
	if got.Class != want.Class {
		t.Fatalf("class: got %q want %q (signal %q)", got.Class, want.Class, got.Signal)
	}
	if got.Signal != want.Signal {
		t.Fatalf("signal: got %q want %q", got.Signal, want.Signal)
	}
}

func TestClassifyCNAMEPlatform(t *testing.T) {
	decision := classifier().Classify(Input{
		Hostname:     "docs.example.com",
		CNAMETargets: []string{"example.github.io"},
	})
	decisionOf(t, decision, Decision{
		Class: ClassPlatform, Signal: "cname example.github.io -> GitHub Pages (platform)",
	})
}

func TestClassifyNXdanglingCNAMEIsUnknown(t *testing.T) {
	// A dangling platform CNAME (typed NXDOMAIN on the target) is
	// recorded, never probed, and named for takeover.
	decision := classifier().Classify(Input{
		Hostname:      "app.example.com",
		CNAMETargets:  []string{"dangling.azurewebsites.net"},
		CNAMENXDomain: true,
	})
	decisionOf(t, decision, Decision{
		Class: ClassUnknown, Signal: "cname dangling.azurewebsites.net -> Azure (nxdomain)",
	})
}

func TestClassifyNXFlagWithoutResolveFactKeepsPlatform(t *testing.T) {
	// Fail-closed: without the resolve fact the suffix match keeps the
	// entry's ordinary class. No evidence means no behavior change.
	decision := classifier().Classify(Input{
		Hostname:     "app.example.com",
		CNAMETargets: []string{"live.azurewebsites.net"},
	})
	decisionOf(t, decision, Decision{
		Class: ClassPlatform, Signal: "cname live.azurewebsites.net -> Azure (platform)",
	})
}
func TestClassifyNXdomainFalseEntryIgnoresResolveFact(t *testing.T) {
	// An entry without the nxdomain flag never reacts to a resolve
	// failure: GitHub Pages stays platform even when the target
	// NXDOMAINs (the flag decides, not the resolver outcome).
	decision := classifier().Classify(Input{
		Hostname:      "docs.example.com",
		CNAMETargets:  []string{"example.github.io"},
		CNAMENXDomain: true,
	})
	decisionOf(t, decision, Decision{
		Class: ClassPlatform, Signal: "cname example.github.io -> GitHub Pages (platform)",
	})
}

func TestClassifyIPProxy(t *testing.T) {
	ip := netip.MustParseAddr("104.16.132.229")
	decision := classifier().Classify(Input{
		Hostname: "example.com",
		IPs:      []netip.Addr{ip},
	})
	decisionOf(t, decision, Decision{
		Class: ClassProxy, Signal: "ip 104.16.0.0/13 in Cloudflare (proxy)",
	})
}

func TestAbsenceEqualsCustomer(t *testing.T) {
	// Direct A record, no CNAME, ASN lookup failed: still customer,
	// never unknown. The IP must be globally
	// routable because the classifier reads RFC 5737 documentation
	// ranges as private; example.com's published A record is the one
	// policy-clean public address for a fixture.
	decision := classifier().Classify(Input{
		Hostname: "shop.example.com",
		IPs:      []netip.Addr{netip.MustParseAddr("93.184.216.34")},
	})
	decisionOf(t, decision, Decision{Class: ClassCustomer, Signal: "no platform signature on direct address"})
}

// TestWildcardPatternRecordedNeverProbed pins the live-target case: a
// certificate wildcard pattern harvested from certspotter is recorded
// with the wildcard signal and never probed, force lists included.
func TestWildcardPatternRecordedNeverProbed(t *testing.T) {
	classifier := NewClassifier(attribution())
	policy := NewPolicy(config.GateConfig{
		ForceActive: []string{"*.example.com"},
	}, nil)
	decision := policy.Apply(classifier.Classify(Input{
		Hostname: "*.example.com",
		IPs:      []netip.Addr{netip.MustParseAddr("192.0.2.9")},
	}))
	if decision.Class != ClassCustomer {
		t.Fatalf("class: got %q want customer", decision.Class)
	}
	if decision.Signal != "wildcard pattern" {
		t.Fatalf("signal: got %q want wildcard pattern", decision.Signal)
	}
	if decision.Action != ActionRecord {
		t.Fatalf("action: got %q want record", decision.Action)
	}
}

func TestPrivateRangeAlwaysPrivate(t *testing.T) {
	for _, ip := range []string{
		"10.0.0.5", "192.168.1.1", "127.0.0.1", "169.254.3.1", "100.64.0.9",
	} {
		decision := classifier().Classify(Input{
			Hostname: "internal.example.com",
			IPs:      []netip.Addr{netip.MustParseAddr(ip)},
		})
		if decision.Class != ClassPrivate {
			t.Fatalf("%s: expected private, got %q (%s)", ip, decision.Class, decision.Signal)
		}
	}
}

func TestPolicyTable(t *testing.T) {
	policy := NewPolicy(config.GateConfig{}, nil)
	cases := []struct {
		class Class
		want  Action
	}{
		{ClassCustomer, ActionFull},
		{ClassProxy, ActionFull},
		{ClassPlatform, ActionFull},
		{ClassCatchAll, ActionRecord},
		{ClassUnknown, ActionNothing},
		{ClassPrivate, ActionRecord},
	}
	for _, tc := range cases {
		got := policy.Apply(Decision{Hostname: "x.example.com", Class: tc.class})
		if got.Action != tc.want {
			t.Fatalf("%s: got %q want %q", tc.class, got.Action, tc.want)
		}
	}
}

// TestCatchAllForceListOverride pins the probabilistic-evidence rule:
// a content catch-all match defaults to record-only, but the operator
// knows the target and force_active promotes it to a full crawl.
func TestCatchAllForceListOverride(t *testing.T) {
	policy := NewPolicy(config.GateConfig{
		ForceActive: []string{"mirror.example.com"},
	}, nil)
	promoted := policy.Apply(Decision{
		Hostname: "mirror.example.com", Class: ClassCatchAll,
	})
	if promoted.Action != ActionFull {
		t.Fatalf("force_active must promote catchall: %q", promoted.Action)
	}
	unlisted := policy.Apply(Decision{
		Hostname: "other.example.com", Class: ClassCatchAll,
	})
	if unlisted.Action != ActionRecord {
		t.Fatalf("catchall default must be record-only: %q", unlisted.Action)
	}
	inactivePolicy := NewPolicy(config.GateConfig{
		ForceInactive: []string{"mirror.example.com"},
	}, nil)
	suppressed := inactivePolicy.Apply(Decision{
		Hostname: "mirror.example.com", Class: ClassCatchAll,
	})
	if suppressed.Action != ActionRecord {
		t.Fatalf("force_inactive must keep catchall at record: %q", suppressed.Action)
	}
}

func TestForceListsOverride(t *testing.T) {
	policy := NewPolicy(config.GateConfig{
		ForceActive:   []string{"platform.example.com"},
		ForceInactive: []string{"shop.example.com"},
	}, nil)
	active := policy.Apply(Decision{Hostname: "platform.example.com", Class: ClassPlatform})
	if active.Action != ActionFull {
		t.Fatalf("force_active must promote: %q", active.Action)
	}
	inactive := policy.Apply(Decision{Hostname: "shop.example.com", Class: ClassCustomer})
	if inactive.Action != ActionRecord {
		t.Fatalf("force_inactive must demote: %q", inactive.Action)
	}
	// force lists never override private.
	private := policy.Apply(Decision{Hostname: "shop.example.com", Class: ClassPrivate})
	if private.Action != ActionRecord {
		t.Fatalf("private must stay record-only: %q", private.Action)
	}
}

// TestDocumentationRangesArePrivate table-tests every documentation
// /24 plus the CGNAT block: dropping one branch of documentationReserved
// or the CGNAT row in isCGNAT must fail the suite.
func TestDocumentationRangesArePrivate(t *testing.T) {
	for _, ip := range []string{
		"192.0.2.9", "198.51.100.7", "203.0.113.44", "100.64.0.9", "100.127.255.1",
	} {
		decision := classifier().Classify(Input{
			Hostname: "t.example.com",
			IPs:      []netip.Addr{netip.MustParseAddr(ip)},
		})
		if decision.Class != ClassPrivate {
			t.Fatalf("%s must be private: %q", ip, decision.Class)
		}
	}
}

// TestClassifyNeverProducesCatchAll pins the classifier contract: the
// catchall class belongs to the catchall stage alone, so a regression
// making Classify return it must fail here.
func TestClassifyNeverProducesCatchAll(t *testing.T) {
	inputs := []Input{
		{Hostname: "shop.example.com", IPs: []netip.Addr{netip.MustParseAddr("93.184.216.34")}},
		{Hostname: "docs.example.com", CNAMETargets: []string{"example.github.io"}},
		{Hostname: "app.example.com", CNAMETargets: []string{"dangling.azurewebsites.net"}, CNAMENXDomain: true},
		{Hostname: "cf.example.com", IPs: []netip.Addr{netip.MustParseAddr("104.16.132.229")}},
		{Hostname: "*.example.com"},
		{Hostname: "int.example.com", IPs: []netip.Addr{netip.MustParseAddr("10.0.0.5")}},
	}
	for _, in := range inputs {
		decision := classifier().Classify(in)
		if decision.Class == ClassCatchAll {
			t.Fatalf("classifier produced catchall for %s", in.Hostname)
		}
	}
}

// fakeScope is a hand-rolled Scope for the policy overlay tests.
type fakeScope struct {
	allowed map[string]bool
}

func (f fakeScope) MatchesHost(hostname string) bool {
	return f.allowed[normalizeHost(hostname)]
}

func (f fakeScope) ExcludesIPs([]netip.Addr) bool { return false }

// cidrExcludeScope carves one range out of the allowlist, the shape
// the policy's CIDR arm consumes.
type cidrExcludeScope struct {
	fakeScope
	exclude netip.Prefix
}

func (c cidrExcludeScope) ExcludesIPs(addrs []netip.Addr) bool {
	for _, addr := range addrs {
		if c.exclude.Contains(addr) {
			return true
		}
	}
	return false
}

// TestPolicyResolvedCIDRExclude pins the IP arm of the scope overlay:
// a host resolving into an excluded range is out_of_scope regardless
// of class or force lists, while private and wildcard decisions keep
// their stronger signal and hosts with no resolved addresses keep the
// host-only decision.
func TestPolicyResolvedCIDRExclude(t *testing.T) {
	exclude := netip.MustParsePrefix("198.51.100.0/24")
	scope := cidrExcludeScope{
		fakeScope: fakeScope{allowed: map[string]bool{"shop.example.com": true}},
		exclude:   exclude,
	}
	policy := NewPolicy(config.GateConfig{}, scope)

	inRange := policy.ApplyResolved(
		Decision{Hostname: "shop.example.com", Class: ClassCustomer},
		[]netip.Addr{netip.MustParseAddr("198.51.100.7")})
	if inRange.Action != ActionOutOfScope {
		t.Fatalf("host resolving into an excluded range must be out_of_scope: %q", inRange.Action)
	}
	outside := policy.ApplyResolved(
		Decision{Hostname: "shop.example.com", Class: ClassCustomer},
		[]netip.Addr{netip.MustParseAddr("192.0.2.7")})
	if outside.Action != ActionFull {
		t.Fatalf("host resolving outside the exclude keeps its action: %q", outside.Action)
	}

	// Scope beats force lists on the IP side too.
	forced := NewPolicy(config.GateConfig{ForceActive: []string{"shop.example.com"}}, scope)
	stillOut := forced.ApplyResolved(
		Decision{Hostname: "shop.example.com", Class: ClassPlatform},
		[]netip.Addr{netip.MustParseAddr("198.51.100.7")})
	if stillOut.Action != ActionOutOfScope {
		t.Fatalf("CIDR exclude must beat force_active: %q", stillOut.Action)
	}

	private := policy.ApplyResolved(
		Decision{Hostname: "shop.example.com", Class: ClassPrivate},
		[]netip.Addr{netip.MustParseAddr("198.51.100.7")})
	if private.Action != ActionRecord {
		t.Fatalf("private must stay record: %q", private.Action)
	}
	wildcard := policy.ApplyResolved(
		Decision{Hostname: "*.example.com", Class: ClassCustomer, Wildcard: true},
		[]netip.Addr{netip.MustParseAddr("198.51.100.7")})
	if wildcard.Action != ActionRecord {
		t.Fatalf("wildcard must stay record: %q", wildcard.Action)
	}
	unresolved := policy.ApplyResolved(
		Decision{Hostname: "shop.example.com", Class: ClassCustomer}, nil)
	if unresolved.Action != ActionFull {
		t.Fatalf("no resolved addresses means no IP arm: %q", unresolved.Action)
	}
}

// TestPolicyScopeOverlay pins the overlay order: a host the scope
// rejects is out_of_scope regardless of class and force lists, while
// private ranges and wildcard patterns still beat the overlay, and a
// nil scope changes nothing.
func TestPolicyScopeOverlay(t *testing.T) {
	scope := fakeScope{allowed: map[string]bool{
		"shop.example.com": true,
	}}

	policy := NewPolicy(config.GateConfig{}, scope)
	out := policy.Apply(Decision{Hostname: "blog.example.com", Class: ClassCustomer})
	if out.Action != ActionOutOfScope {
		t.Fatalf("out-of-scope host must read out_of_scope: %q", out.Action)
	}
	in := policy.Apply(Decision{Hostname: "shop.example.com", Class: ClassCustomer})
	if in.Action != ActionFull {
		t.Fatalf("in-scope host keeps its class action: %q", in.Action)
	}

	// Scope rejects even force-active hosts: the overlay sits before
	// the force lists.
	forced := NewPolicy(config.GateConfig{ForceActive: []string{"blog.example.com"}}, scope)
	suppressed := forced.Apply(Decision{Hostname: "blog.example.com", Class: ClassPlatform})
	if suppressed.Action != ActionOutOfScope {
		t.Fatalf("scope must beat force_active: %q", suppressed.Action)
	}

	// Private and wildcard guards sit before the overlay.
	private := NewPolicy(config.GateConfig{}, scope)
	privateDecision := private.Apply(Decision{Hostname: "blog.example.com", Class: ClassPrivate})
	if privateDecision.Action != ActionRecord {
		t.Fatalf("private must stay record: %q", privateDecision.Action)
	}
	wildcard := private.Apply(Decision{Hostname: "*.example.com", Class: ClassCustomer, Wildcard: true})
	if wildcard.Action != ActionRecord {
		t.Fatalf("wildcard must stay record: %q", wildcard.Action)
	}
}
