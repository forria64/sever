package fetch

import (
	"strings"
	"sync"

	"golang.org/x/net/publicsuffix"
)

type targetHeaders struct {
	headers []Header
	allowed func(host string) bool
}

// TargetSet is the concurrency-safe register of live targets whose
// requests carry researcher headers. The run manager registers a
// target's apex, its stored headers, and its accepted-scope predicate
// when the run starts and removes it when the run exits. The shared
// fetch client asks HeadersForHost for each request host, so headers
// ride only hosts inside a live target's accepted scope and never a
// third-party endpoint.
type TargetSet struct {
	mu      sync.Mutex
	targets map[string]targetHeaders
}

// NewTargetSet builds an empty register.
func NewTargetSet() *TargetSet {
	return &TargetSet{targets: map[string]targetHeaders{}}
}

// Add registers one apex with its researcher headers and accepted
// scope predicate. The headers slice is copied; a nil or empty header
// list registers an inert target.
func (t *TargetSet) Add(apex string, headers []Header, allowed func(host string) bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.targets == nil {
		t.targets = map[string]targetHeaders{}
	}
	copied := append([]Header(nil), headers...)
	t.targets[strings.ToLower(apex)] = targetHeaders{headers: copied, allowed: allowed}
}

// Remove deregisters one apex.
func (t *TargetSet) Remove(apex string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.targets, strings.ToLower(apex))
}

// HeadersForHost returns a copy of the headers registered for the
// request host's target when the accepted-scope predicate allows it.
// A host whose public-suffix apex cannot match a registered target, or
// whose predicate rejects it, gets no headers.
func (t *TargetSet) HeadersForHost(host string) []Header {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if host == "" {
		return nil
	}
	apex, err := publicsuffix.EffectiveTLDPlusOne(host)
	if err != nil {
		return nil
	}
	t.mu.Lock()
	target, ok := t.targets[strings.ToLower(apex)]
	t.mu.Unlock()
	if !ok || target.allowed == nil || !target.allowed(host) {
		return nil
	}
	return append([]Header(nil), target.headers...)
}
