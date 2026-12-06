package gate

import (
	"strings"

	"github.com/forria/sever/internal/config"
)

// Policy maps a class to the allowed actions. It is a pure function of
// class plus config: operator force lists and the light-tier switch
// live here, never in the classifier.
type Policy struct {
	lightTier     bool
	forceActive   map[string]bool
	forceInactive map[string]bool
}

// NewPolicy builds the policy layer from config.
func NewPolicy(cfg config.GateConfig) *Policy {
	forceActive := make(map[string]bool, len(cfg.ForceActive))
	for _, hostname := range cfg.ForceActive {
		forceActive[normalizeHost(hostname)] = true
	}
	forceInactive := make(map[string]bool, len(cfg.ForceInactive))
	for _, hostname := range cfg.ForceInactive {
		forceInactive[normalizeHost(hostname)] = true
	}
	return &Policy{
		lightTier:     cfg.PlatformLightTier,
		forceActive:   forceActive,
		forceInactive: forceInactive,
	}
}

// Apply decides the action for one decision. Operator force lists win
// over classification: force_active promotes a host to full crawl even
// when the classifier said platform, and force_inactive demotes
// anything to record-only. Private ranges and wildcard patterns are
// never overridden: a wildcard pattern is not a host, and force lists
// name concrete hostnames.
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
	if p.forceInactive[host] {
		decision.Action = ActionRecord
		return decision
	}
	if p.forceActive[host] {
		decision.Action = ActionFull
		return decision
	}
	decision.Action = classAction(decision.Class, p.lightTier)
	return decision
}

func classAction(class Class, lightTier bool) Action {
	switch class {
	case ClassCustomer, ClassProxy:
		return ActionFull
	case ClassPlatform:
		if lightTier {
			return ActionLight
		}
		return ActionFull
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
