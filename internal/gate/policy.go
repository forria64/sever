package gate

import (
	"net/netip"
	"strings"
)

// PolicyOptions carries the policy inputs that come from operator
// config: the host force lists.
type PolicyOptions struct {
	ForceActive   []string
	ForceInactive []string
}

// Policy maps a class to the allowed actions. It is a pure function of
// class plus policy options plus run scope: operator force lists and
// the scope overlay live here, never in the classifier.
type Policy struct {
	forceActive   map[string]bool
	forceInactive map[string]bool
	scope         Scope
}

// Scope is the host-allowlist consumer the policy needs. The run's
// scope.Matcher satisfies it; nil means no scope restriction.
type Scope interface {
	MatchesHost(hostname string) bool
	// ExcludesIPs reports whether any resolved address falls inside
	// a CIDR exclude, so a host is out of scope by where it resolves,
	// not only by its name.
	ExcludesIPs(addrs []netip.Addr) bool
}

// NewPolicy builds the policy layer from the options and the run's
// scope. A nil scope imposes no restriction, which keeps the zero-config
// behavior identical to the pre-scope one.
func NewPolicy(cfg PolicyOptions, scope Scope) *Policy {
	forceActive := make(map[string]bool, len(cfg.ForceActive))
	for _, hostname := range cfg.ForceActive {
		forceActive[normalizeHost(hostname)] = true
	}
	forceInactive := make(map[string]bool, len(cfg.ForceInactive))
	for _, hostname := range cfg.ForceInactive {
		forceInactive[normalizeHost(hostname)] = true
	}
	return &Policy{
		forceActive:   forceActive,
		forceInactive: forceInactive,
		scope:         scope,
	}
}

// Apply decides the action for one decision. The scope overlay sits
// after the private and wildcard guards and before the force lists: a
// host the run's allowlist rejects is out_of_scope regardless of class
// or force lists, while private ranges and wildcard patterns are never
// overridden by anything. Operator force lists win over
// classification: force_active promotes a host to full crawl even
// when the classifier said platform, and force_inactive demotes
// anything to record-only.
func (p *Policy) Apply(decision Decision) Decision {
	if decision.Class == ClassPrivate {
		decision.Action = ActionRecord
		return decision
	}
	if decision.Wildcard {
		decision.Action = ActionRecord
		return decision
	}
	host := normalizeHost(decision.Hostname)
	if p.scope != nil && !p.scope.MatchesHost(host) {
		decision.Action = ActionOutOfScope
		return decision
	}
	if p.forceInactive[host] {
		decision.Action = ActionRecord
		return decision
	}
	if p.forceActive[host] {
		decision.Action = ActionFull
		return decision
	}
	decision.Action = classAction(decision.Class)
	return decision
}

// ApplyResolved decides the action for a host whose addresses the run
// has resolved: the usual overlay, then the CIDR-exclude arm, so a
// host resolving into an excluded range is out of scope even when the
// hostname itself matches. The arm runs after Apply, so scope still
// beats force lists; private and wildcard decisions keep their
// stronger signal, and callers without resolved addresses use Apply.
func (p *Policy) ApplyResolved(decision Decision, addrs []netip.Addr) Decision {
	decision = p.Apply(decision)
	if decision.Action == ActionOutOfScope ||
		decision.Class == ClassPrivate || decision.Wildcard {
		return decision
	}
	if p.scope != nil && p.scope.ExcludesIPs(addrs) {
		decision.Action = ActionOutOfScope
	}
	return decision
}

func classAction(class Class) Action {
	switch class {
	case ClassCustomer, ClassProxy, ClassPlatform:
		return ActionFull
	case ClassCatchAll:
		return ActionRecord
	case ClassUnknown:
		return ActionNothing
	case ClassPrivate:
		return ActionRecord
	default:
		return ActionNothing
	}
}

func normalizeHost(hostname string) string {
	return lower(strings.TrimSuffix(strings.TrimSpace(hostname), "."))
}

func lower(s string) string {
	return strings.ToLower(s)
}
