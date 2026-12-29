package discovery

import "strings"

// ScopeSeedHosts builds the deduplicated seed list from exact in-scope
// hostnames plus the target apex. Callers filter scope entries for
// inclusion and exclusions before calling; the helper keeps no scope
// dependency of its own.
func ScopeSeedHosts(exactHosts []string, apex string) []string {
	seen := map[string]bool{}
	var seeds []string
	add := func(host string) {
		host = strings.ToLower(strings.TrimSpace(host))
		if host == "" || seen[host] {
			return
		}
		seen[host] = true
		seeds = append(seeds, host)
	}
	add(apex)
	for _, host := range exactHosts {
		add(host)
	}
	return seeds
}
