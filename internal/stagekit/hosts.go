package stagekit

import (
	"context"
	"fmt"
	"net/url"
	"slices"
	"sort"
	"strings"

	"github.com/forria64/sever/internal/gate"
	"github.com/forria64/sever/internal/store"
)

// MaxListRows bounds list queries that feed stage host selection.
const MaxListRows = 100000

// FormatSortedCounts renders a count map with sorted keys so summary
// event details stay deterministic.
func FormatSortedCounts(counts map[string]int) string {
	keys := make([]string, 0, len(counts))
	for key := range counts {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	parts := make([]string, 0, len(keys))
	for _, key := range keys {
		parts = append(parts, fmt.Sprintf("%s=%d", key, counts[key]))
	}
	return strings.Join(parts, ", ")
}

// SplitGateHosts returns the hosts whose gate action allows a full
// crawl, deduplicated in decision order.
func SplitGateHosts(decisions []gate.Decision) (full []string) {
	seenFull := map[string]bool{}
	for _, decision := range decisions {
		switch decision.Action {
		case gate.ActionFull:
			if !seenFull[decision.Hostname] {
				seenFull[decision.Hostname] = true
				full = append(full, decision.Hostname)
			}
		case gate.ActionRecord, gate.ActionNothing, gate.ActionOutOfScope:
			// recorded only; out-of-scope never crawls
		}
	}
	return full
}

// PrioritizedProbeHosts returns the run's crawlable, non-dormant hosts
// ordered api/graphql-tagged first, then alphabetical. A failed tag
// read logs a warning under stage and leaves the alphabetical order.
func PrioritizedProbeHosts(
	ctx context.Context, db *store.DB, decisions []gate.Decision,
	progress Progress, stage, target string,
) ([]string, error) {
	hosts := SplitGateHosts(decisions)
	dormant, err := db.DormantHostnames(ctx, MaxListRows)
	if err != nil {
		return nil, err
	}
	hosts = DropDormant(hosts, dormant)
	tagPriority := map[string]bool{}
	if tags, tagErr := db.ListHostTags(ctx, "", MaxListRows); tagErr != nil {
		progress.Logf(ctx, stage, "warn", target,
			"host tag read failed", "%s host priority disabled: %v", stage, tagErr)
	} else {
		for _, row := range tags {
			if row.Tag == "api" || row.Tag == "graphql" {
				tagPriority[strings.ToLower(row.Hostname)] = true
			}
		}
	}
	sort.SliceStable(hosts, func(i, j int) bool {
		pi := tagPriority[strings.ToLower(hosts[i])]
		pj := tagPriority[strings.ToLower(hosts[j])]
		if pi != pj {
			return pi
		}
		return hosts[i] < hosts[j]
	})
	return hosts, nil
}

// DecisionOfHost finds the gate decision for a host,
// case-insensitively; not found is a typed bool, and callers treat a
// missing decision as unknown-class with no allowed action.
func DecisionOfHost(host string, decisions []gate.Decision) (gate.Decision, bool) {
	for _, decision := range decisions {
		if strings.EqualFold(decision.Hostname, host) {
			return decision, true
		}
	}
	return gate.Decision{}, false
}

// DropDormant filters hostnames carrying the dormant marker.
func DropDormant(hosts []string, dormant map[string]bool) []string {
	if len(dormant) == 0 {
		return hosts
	}
	kept := hosts[:0]
	for _, host := range hosts {
		if !dormant[strings.ToLower(host)] {
			kept = append(kept, host)
		}
	}
	return kept
}

// HostOfURL extracts the hostname from a raw URL, empty on failure.
func HostOfURL(raw string) string {
	parsed, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return parsed.Hostname()
}

// HostsUnderZone returns the hosts whose zone is zone by suffix,
// equality included: the host's own nearest enclosing candidate. The
// caller has already routed hosts past zones without baselines.
// Hosts and zones are lowercase.
func HostsUnderZone(zone string, hosts []string) []string {
	var under []string
	for _, host := range hosts {
		if host == zone || strings.HasSuffix(host, "."+zone) {
			under = append(under, host)
		}
	}
	return under
}
