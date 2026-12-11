package fetch

import (
	"strings"
	"sync"

	"golang.org/x/net/publicsuffix"
)

// TargetSet is the concurrency-safe register of the apex domains whose
// traffic carries identity headers. The run manager adds a target's
// apex when the run starts and removes it when the run exits; the
// shared fetch client's header predicate consults CoversHost, so a
// header rides request hosts whose public-suffix apex is a live
// target and never a third-party endpoint.
type TargetSet struct {
	mu     sync.Mutex
	apexes map[string]bool
}

// NewTargetSet builds an empty register.
func NewTargetSet() *TargetSet {
	return &TargetSet{apexes: map[string]bool{}}
}

// Add registers one apex.
func (t *TargetSet) Add(apex string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.apexes == nil {
		t.apexes = map[string]bool{}
	}
	t.apexes[apex] = true
}

// Remove deregisters one apex.
func (t *TargetSet) Remove(apex string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.apexes, apex)
}

// CoversHost reports whether the request host belongs to a live
// target: its public-suffix apex is a registered apex. The host is
// lowercased first because EffectiveTLDPlusOne copies input case
// through, so a mixed-case apex would miss the lowercased register.
// A host whose pseudo-apex cannot match a registered target (an IP
// literal yields a pseudo-apex such as "2.9", a malformed name yields
// an error) never qualifies.
func (t *TargetSet) CoversHost(host string) bool {
	host = strings.ToLower(strings.TrimSpace(host))
	apex, err := publicsuffix.EffectiveTLDPlusOne(host)
	if err != nil {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.apexes[strings.ToLower(apex)]
}
