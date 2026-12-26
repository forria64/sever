// Package nmap runs lane C: the optional port-scan pass over
// customer-owned non-proxied IPs. The scanner runs behind a small
// interface so tests inject a fake; the binary missing means the lane
// skips with a loud named log line.
package nmap

import (
	"context"
	"fmt"
	"sort"
)

// fixedPorts is the pinned 18-port set (hardcoded law).
var fixedPorts = []int{21, 22, 25, 53, 80, 110, 143, 443, 445, 993, 995, 3306, 3389, 5432, 5900, 6379, 8080, 8443}

// PortRecord is one scan finding.
type PortRecord struct {
	IP        string
	Port      int
	Proto     string
	State     string
	Service   string
	Product   string
	Version   string
	Hostnames []string
}

// Scanner is the interface lane C drives (the one justified test
// double; production runs the real wrapper).
type Scanner interface {
	Scan(ctx context.Context, ip string, ports []int) ([]PortRecord, error)
	// Available reports whether the nmap binary is usable.
	Available(ctx context.Context) (bool, string)
}

// Lane runs the scan pass over the eligible IP list.
type Lane struct {
	Scanner    Scanner
	ExtraPorts []int
	MaxIPs     int
	Enabled    bool
}

// EligibleIPs filters to customer-owned non-proxied IPs, prioritized by
// subdomain count, capped by config.
func EligibleIPs(records []IPCandidate, max int) []string {
	type scored struct {
		ip     string
		weight int
	}
	var scoredList []scored
	for _, record := range records {
		if record.Proxied || record.Private || record.Class != "customer" {
			continue
		}
		scoredList = append(scoredList, scored{ip: record.IP, weight: record.SubdomainCount})
	}
	sort.Slice(scoredList, func(i, j int) bool {
		if scoredList[i].weight != scoredList[j].weight {
			return scoredList[i].weight > scoredList[j].weight
		}
		return scoredList[i].ip < scoredList[j].ip
	})
	if len(scoredList) > max {
		scoredList = scoredList[:max]
	}
	ips := make([]string, 0, len(scoredList))
	for _, entry := range scoredList {
		ips = append(ips, entry.ip)
	}
	return ips
}

// IPCandidate is the gate-context input for eligibility.
type IPCandidate struct {
	IP             string
	Class          string
	Proxied        bool
	Private        bool
	SubdomainCount int
}

// PortSet merges the pinned set with config extras.
func PortSet(extra []int) []int {
	seen := map[int]bool{}
	for _, port := range fixedPorts {
		seen[port] = true
	}
	for _, port := range extra {
		if port > 0 && port <= 65535 {
			seen[port] = true
		}
	}
	ports := make([]int, 0, len(seen))
	for port := range seen {
		ports = append(ports, port)
	}
	sort.Ints(ports)
	return ports
}

// Run executes lane C: skip loudly when disabled or the binary is
// missing, otherwise scan each eligible IP. Every error is per-IP
// fail-soft and reported in the result list.
func (l *Lane) Run(ctx context.Context, candidates []IPCandidate) ([]PortRecord, []string, error) {
	var notes []string
	if !l.Enabled {
		notes = append(notes, "port scan disabled by config; skipping")
		return nil, notes, nil
	}
	available, detail := l.Scanner.Available(ctx)
	if !available {
		notes = append(notes, fmt.Sprintf("nmap binary unavailable: %s; port scan skipped", detail))
		return nil, notes, nil
	}

	ips := EligibleIPs(candidates, l.MaxIPs)
	if len(ips) == 0 {
		notes = append(notes, "no eligible customer-owned IPs for port scan")
		return nil, notes, nil
	}

	ports := PortSet(l.ExtraPorts)
	var records []PortRecord
	for _, ip := range ips {
		select {
		case <-ctx.Done():
			return records, notes, ctx.Err()
		default:
		}
		found, err := l.Scanner.Scan(ctx, ip, ports)
		if err != nil {
			notes = append(notes, fmt.Sprintf("scan %s failed: %v", ip, err))
			continue
		}
		records = append(records, found...)
	}
	return records, notes, nil
}
