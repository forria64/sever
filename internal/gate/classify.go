// Package gate classifies hosts into the five scope classes and maps
// each class to the actions the pipeline may take. The classifier is
// pure and fail-closed; the policy layer is a pure function of class,
// config, and the run's scope, so policy changes never touch
// classification logic.
package gate

import (
	"fmt"
	"net/netip"
	"strings"

	"github.com/forria64/sever/internal/signatures"
)

// Class names the five scope classes.
type Class string

const (
	ClassPlatform Class = "platform"
	ClassProxy    Class = "proxy"
	ClassCustomer Class = "customer"
	ClassUnknown  Class = "unknown"
	ClassPrivate  Class = "private"
	// ClassCatchAll is assigned after the gate by the catchall stage:
	// a customer-classified host whose responses match the zone's
	// catch-all baseline fingerprint. The classifier never produces it.
	ClassCatchAll Class = "catchall"
)

// Action names what the policy layer allows for one class.
type Action string

const (
	ActionFull    Action = "full"
	ActionRecord  Action = "record"
	ActionNothing Action = "nothing"
	// ActionOutOfScope marks a host the run's scope allowlist rejects.
	// Storage treats it like record, but the view and the classified
	// log event name it distinctly so an operator sees why a host was
	// never touched. The classifier never produces it: the policy
	// layer does, from the run's scope input.
	ActionOutOfScope Action = "out_of_scope"
)

// Input is everything the classifier sees. IPs are pre-parsed.
type Input struct {
	Hostname     string
	CNAMETargets []string
	IPs          []netip.Addr
	// CNAMENXDomain marks that the host's CNAME target failed
	// resolution with NXDOMAIN (typed, not a transport guess). The
	// classifier consults it only after a CNAME suffix match.
	CNAMENXDomain bool
}

// Decision is the classification result plus the deciding signal.
type Decision struct {
	Hostname string
	Class    Class
	Signal   string
	Action   Action
	// Wildcard marks a certificate wildcard pattern such as
	// "*.example.com": a name shape, not a resolvable host.
	Wildcard bool
}

// Classifier evaluates hosts against the attribution table.
type Classifier struct {
	attribution []signatures.AttributionEntry
}

// NewClassifier takes the loaded attribution set.
func NewClassifier(attribution []signatures.AttributionEntry) *Classifier {
	return &Classifier{attribution: attribution}
}

// Classify applies the fixed signal order: wildcard pattern, private
// range, CNAME suffix lookup, IP CIDR membership. The Cymru ASN
// contributes only the hosting label, appended by the run layer
// (jobs.Runner) after classification - the classifier never logs and
// never decides on it. Absence of a platform signature on a direct A
// record means customer.
func (c *Classifier) Classify(in Input) Decision {
	decision := Decision{Hostname: in.Hostname, Class: ClassCustomer}

	if isWildcardPattern(in.Hostname) {
		decision.Wildcard = true
		decision.Signal = "wildcard pattern"
		return decision
	}

	for _, ip := range in.IPs {
		if isPrivateIP(ip) {
			decision.Class = ClassPrivate
			decision.Signal = fmt.Sprintf("private ip %s", ip)
			return decision
		}
	}

	if suffix, entry := c.matchCNAMESuffix(in.CNAMETargets); entry != nil {
		// A dangling platform CNAME (typed NXDOMAIN on the target)
		// is unknown: recorded, never probed, flagged for takeover.
		// Without the resolve fact the entry classifies as usual -
		// fail-closed means no behavior change without evidence.
		if in.CNAMENXDomain && entry.NXDomain {
			decision.Class = ClassUnknown
			decision.Signal = fmt.Sprintf("cname %s -> %s (nxdomain)", suffix, entry.Name)
			return decision
		}
		decision.Class = classificationToClass(entry.Classification)
		decision.Signal = fmt.Sprintf("cname %s -> %s (%s)", suffix, entry.Name, entry.Classification)
		return decision
	}

	if cidr, entry := c.matchIPCIDR(in.IPs); entry != nil {
		decision.Class = classificationToClass(entry.Classification)
		decision.Signal = fmt.Sprintf("ip %s in %s (%s)", cidr, entry.Name, entry.Classification)
		return decision
	}

	decision.Class = ClassCustomer
	decision.Signal = "no platform signature on direct address"
	return decision
}

// isWildcardPattern reports whether the hostname is a certificate
// wildcard pattern rather than a concrete host.
func isWildcardPattern(hostname string) bool {
	return strings.HasPrefix(hostname, "*.")
}

func (c *Classifier) matchCNAMESuffix(targets []string) (string, *signatures.AttributionEntry) {
	for _, target := range targets {
		target = strings.ToLower(strings.TrimSuffix(target, "."))
		if target == "" {
			continue
		}
		for i := range c.attribution {
			entry := &c.attribution[i]
			if entry.CNAMESuffix == "" {
				continue
			}
			if target == entry.CNAMESuffix || strings.HasSuffix(target, "."+entry.CNAMESuffix) {
				return target, entry
			}
		}
	}
	return "", nil
}

func (c *Classifier) matchIPCIDR(ips []netip.Addr) (netip.Prefix, *signatures.AttributionEntry) {
	for _, ip := range ips {
		if ip.Is4In6() {
			ip = ip.Unmap()
		}
		for i := range c.attribution {
			entry := &c.attribution[i]
			for _, prefix := range entry.IPCIDRs {
				if prefix.Contains(ip) {
					return prefix, entry
				}
			}
		}
	}
	return netip.Prefix{}, nil
}

// isPrivateIP screens the never-probe shapes. IPv4-in-IPv6 unmaps
// first: the same private address evaluated in both encodings must
// screen identically, or a ::ffff: form falls through to platform
// classification.
func isPrivateIP(ip netip.Addr) bool {
	if ip.Is4In6() {
		ip = ip.Unmap()
	}
	return ip.IsPrivate() ||
		ip.IsLoopback() ||
		ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() ||
		ip.IsUnspecified() ||
		isCGNAT(ip) ||
		ip.Is4() && documentationReserved(ip)
}

func isCGNAT(ip netip.Addr) bool {
	if !ip.Is4() {
		return false
	}
	octets := ip.As4()
	return octets[0] == 100 && octets[1] >= 64 && octets[1] <= 127
}

func documentationReserved(ip netip.Addr) bool {
	octets := ip.As4()
	return octets[0] == 192 && octets[1] == 0 && octets[2] == 2 ||
		octets[0] == 198 && octets[1] == 51 && octets[2] == 100 ||
		octets[0] == 203 && octets[1] == 0 && octets[2] == 113
}

func classificationToClass(c signatures.Classification) Class {
	switch c {
	case signatures.ClassificationPlatform:
		return ClassPlatform
	case signatures.ClassificationProxy:
		return ClassProxy
	default:
		return ClassUnknown
	}
}
