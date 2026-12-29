package jobs

import (
	"context"
	"net/netip"
	"strings"

	"github.com/forria64/sever/internal/discovery"
	"github.com/forria64/sever/internal/gate"
	"github.com/forria64/sever/internal/scope"
	"github.com/forria64/sever/internal/signatures"
	"github.com/forria64/sever/internal/stagekit"
	"github.com/forria64/sever/internal/store"
)

// dynamicProxyEntries builds attribution entries from the already-loaded
// dynamic CIDR feeds (stageGate refreshes them at run start). The
// classifier is pure, so lane C rebuilds the same input instead of
// re-classifying proxy-edge IPs as customer.
func dynamicProxyEntries(deps StageDeps) []signatures.AttributionEntry {
	if deps.CIDRs == nil || !deps.Config.Gate.DynamicCIDRs || len(deps.Sigs.CidrSources) == 0 {
		return nil
	}
	var dynamic []signatures.AttributionEntry
	for _, source := range deps.Sigs.CidrSources {
		prefixes := deps.CIDRs.Prefixes(source.Name)
		if len(prefixes) == 0 {
			continue
		}
		dynamic = append(dynamic, signatures.AttributionEntry{
			Name:           "dynamic/" + source.Name,
			IPCIDRs:        prefixes,
			Classification: signatures.ClassificationProxy,
		})
	}
	return dynamic
}

// gateClassifier builds the classifier with the dynamic proxy entries
// merged ahead of the static attribution table.
func (r *StageRunner) gateClassifier() *gate.Classifier {
	deps := r.Deps
	if dynamic := dynamicProxyEntries(deps); len(dynamic) > 0 {
		return gate.NewClassifier(append(dynamic, deps.Sigs.Attribution...))
	}
	return gate.NewClassifier(deps.Sigs.Attribution)
}

// stageGate classifies every discovered hostname and writes the class
// back to the subdomains table. The run's scope matcher overlays the
// action, never the class: hostname exclusion in the policy, plus the
// CIDR arm over each host's resolved addresses.
func (r *StageRunner) stageGate(
	ctx context.Context, db *store.DB, progress Progress, matcher scope.Matcher, target string,
) ([]gate.Decision, error) {
	deps := r.Deps
	policy := gate.NewPolicy(gate.PolicyOptions{
		ForceActive:   deps.Config.Gate.ForceActive,
		ForceInactive: deps.Config.Gate.ForceInactive,
	}, matcher)

	// Dynamic proxy feeds snapshot at run start: the classifier is
	// pure, so the prefixes are an input, never mid-run mutation. A
	// nil fetcher or a disabled config keeps the static attribution
	// CIDRs alone. Per-source refresh_hours = 0 fetches every run.
	if deps.CIDRs != nil && deps.Config.Gate.DynamicCIDRs && len(deps.Sigs.CidrSources) > 0 {
		for _, note := range deps.CIDRs.Refresh(ctx, deps.Sigs.CidrSources) {
			progress.Logf(ctx, "gate", "warn", "", "dynamic cidr feed", "%s", note)
		}
	}
	classifier := r.gateClassifier()

	// DNS CNAME records and IP records feed the classifier.
	dnsRecords, err := db.ListDNS(ctx, "CNAME", stagekit.MaxListRows)
	if err != nil {
		return nil, err
	}
	cnameByOwner := map[string][]string{}
	for _, record := range dnsRecords {
		owner := strings.ToLower(record.Owner)
		cnameByOwner[owner] = append(cnameByOwner[owner], record.Value)
	}
	// Hosts whose CNAME target points at an nxdomain-flagged entry get
	// one typed re-resolve: NXDOMAIN downgrades the class to unknown
	// (dangling platform name), and the resolve fact must be fresh,
	// not inherited from an earlier stage's records. The re-resolve
	// query names the matching target, not the first CNAME in the list.
	nxSuffixes := map[string]bool{}
	for i := range deps.Sigs.Attribution {
		entry := &deps.Sigs.Attribution[i]
		if entry.NXDomain && entry.CNAMESuffix != "" {
			nxSuffixes[entry.CNAMESuffix] = true
		}
	}
	resolveTarget := func(targets []string) string {
		for _, target := range targets {
			target = strings.ToLower(strings.TrimSuffix(target, "."))
			for suffix := range nxSuffixes {
				if target == suffix || strings.HasSuffix(target, "."+suffix) {
					return target
				}
			}
		}
		return ""
	}
	nxByOwner := map[string]bool{}
	budget := discovery.NewQueryBudget(deps.Config.Discovery.MaxResolutionQueries)
	resolvedCount := 0
	for owner, targets := range cnameByOwner {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		target := resolveTarget(targets)
		if target == "" {
			continue
		}
		if !budget.Spend() {
			progress.Logf(ctx, "gate", "warn", target, "cname resolution budget exhausted",
				"%d re-resolves issued", resolvedCount)
			break
		}
		resolvedCount++
		resolveCtx, cancel := context.WithTimeout(ctx, dnsQueryTimeout)
		_, resolveErr := deps.Resolver.LookupHost(resolveCtx, target)
		cancel()
		if stagekit.IsTypedNXDomain(resolveErr) {
			nxByOwner[owner] = true
		}
	}
	ipRecords, err := db.ListIPRecords(ctx, "", deps.Config.IP.MaxUniqueIPs)
	if err != nil {
		return nil, err
	}
	ipByAddr := map[string]store.IPRecord{}
	hostingByIP := map[string]string{}
	for _, record := range ipRecords {
		ipByAddr[record.IP] = record
		if record.Hosting != "" {
			hostingByIP[record.IP] = record.Hosting
		}
	}

	subdomains, err := db.ListSubdomains(ctx, "", stagekit.MaxListRows)
	if err != nil {
		return nil, err
	}
	decisions := make([]gate.Decision, 0, len(subdomains))
	classCounts := map[string]int{}
	for _, row := range subdomains {
		var addresses []netip.Addr
		for _, ipString := range row.IPs {
			addr, parseErr := netip.ParseAddr(ipString)
			if parseErr == nil {
				addresses = append(addresses, addr)
			}
		}
		decision := classifier.Classify(gate.Input{
			Hostname:      row.Hostname,
			CNAMETargets:  cnameByOwner[strings.ToLower(row.Hostname)],
			IPs:           addresses,
			CNAMENXDomain: nxByOwner[strings.ToLower(row.Hostname)],
		})
		decision = policy.ApplyResolved(decision, addresses)
		if row.Resolution == "out-of-scope" {
			decision.Action = gate.ActionOutOfScope
		}
		// Hosting label: appended metadata after the deciding signal,
		// from any labeled IP the host resolves to. Class and signal
		// precedence untouched.
		signal := decision.Signal
		for _, addr := range addresses {
			if label, ok := hostingByIP[addr.String()]; ok {
				signal += "; hosting: " + label
				break
			}
		}
		if err := db.SetSubdomainGate(ctx, row.Hostname, string(decision.Class), signal); err != nil {
			return nil, err
		}
		// The per-host classification is data, not an event: the run
		// summary carries the class histogram and every row lands in
		// the gate table for inspection.
		decisions = append(decisions, decision)
		classCounts[string(decision.Class)]++
	}
	progress.Logf(ctx, "gate", "info", target, "gate done",
		"%d hosts: %s", len(subdomains), stagekit.FormatSortedCounts(classCounts))
	progress.SetStage(ctx, "gate", len(subdomains), len(subdomains))
	return decisions, nil
}
