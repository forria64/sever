package nmap

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
)

type fakeScanner struct {
	available  bool
	detail     string
	records    []PortRecord
	err        error
	scannedIPs []string
}

func (f *fakeScanner) Scan(_ context.Context, ip string, ports []int) ([]PortRecord, error) {
	f.scannedIPs = append(f.scannedIPs, ip)
	if f.err != nil {
		return nil, f.err
	}
	return f.records, nil
}

func (f *fakeScanner) Available(context.Context) (bool, string) {
	return f.available, f.detail
}

func TestEligibleIPsFilterAndPrioritize(t *testing.T) {
	candidates := []IPCandidate{
		{IP: "192.0.2.10", Class: "customer", SubdomainCount: 1},
		{IP: "192.0.2.20", Class: "customer", SubdomainCount: 5},
		{IP: "192.0.2.30", Class: "customer", SubdomainCount: 5},
		{IP: "104.16.1.1", Class: "proxy", Proxied: true, SubdomainCount: 9},
		{IP: "10.0.0.1", Class: "customer", Private: true, SubdomainCount: 9},
		{IP: "192.0.2.40", Class: "platform", SubdomainCount: 3},
	}
	ips := EligibleIPs(candidates, 25)
	if len(ips) != 3 {
		t.Fatalf("eligible set wrong: %v", ips)
	}
	// Highest subdomain count first; ties break deterministically on
	// the lower IP, so the disjunction must stay exact.
	if ips[0] != "192.0.2.20" {
		t.Fatalf("prioritization wrong: %v", ips)
	}
	if contains(ips, "104.16.1.1") || contains(ips, "10.0.0.1") {
		t.Fatalf("proxied or private IP eligible: %v", ips)
	}
	if contains(ips, "192.0.2.40") {
		t.Fatalf("platform IP eligible: %v", ips)
	}
}

func TestEligibleIPsCap(t *testing.T) {
	var candidates []IPCandidate
	for i := 0; i < 10; i++ {
		candidates = append(candidates, IPCandidate{
			IP:    fmt.Sprintf("192.0.2.%d", 10+i),
			Class: "customer",
		})
	}
	ips := EligibleIPs(candidates, 3)
	if len(ips) != 3 {
		t.Fatalf("cap wrong: %v", ips)
	}
}

func TestPortSetMergesExtras(t *testing.T) {
	ports := PortSet([]int{8443, 9999, 70000, -1})
	if len(ports) != 19 {
		t.Fatalf("port set wrong: %v", ports)
	}
	if !containsInt(ports, 9999) || containsInt(ports, 70000) || containsInt(ports, -1) {
		t.Fatalf("extra port handling wrong: %v", ports)
	}
	if ports[0] != 21 {
		t.Fatalf("sorted set wrong: %v", ports)
	}
}

func TestLaneSkipsWhenDisabled(t *testing.T) {
	lane := &Lane{Enabled: false}
	records, notes, err := lane.Run(context.Background(), nil)
	if err != nil || len(records) != 0 {
		t.Fatalf("disabled lane must be a no-op: %v %v", records, err)
	}
	if len(notes) != 1 || !strings.Contains(notes[0], "disabled") {
		t.Fatalf("skip note missing: %v", notes)
	}
	if !strings.Contains(notes[0], "port scan") {
		t.Fatalf("skip note must name the port scan: %v", notes)
	}
}

func TestLaneSkipsLoudlyWhenBinaryMissing(t *testing.T) {
	lane := &Lane{
		Enabled: true,
		Scanner: &fakeScanner{available: false, detail: "not found in PATH"},
		MaxIPs:  25,
	}
	records, notes, err := lane.Run(context.Background(), []IPCandidate{
		{IP: "192.0.2.1", Class: "customer"},
	})
	if err != nil || len(records) != 0 {
		t.Fatalf("missing binary must skip: %v %v", records, err)
	}
	if len(notes) != 1 || !strings.Contains(notes[0], "unavailable") {
		t.Fatalf("loud skip note missing: %v", notes)
	}
	if !strings.Contains(notes[0], "port scan") {
		t.Fatalf("skip note must name the port scan: %v", notes)
	}
}

func TestLaneScansEligibleIPs(t *testing.T) {
	scanner := &fakeScanner{
		available: true,
		records:   []PortRecord{{IP: "192.0.2.1", Port: 443, Proto: "tcp", State: "open"}},
	}
	lane := &Lane{
		Enabled: true,
		Scanner: scanner,
		MaxIPs:  25,
	}
	records, notes, err := lane.Run(context.Background(), []IPCandidate{
		{IP: "192.0.2.1", Class: "customer", SubdomainCount: 2},
		{IP: "192.0.2.2", Class: "proxy", Proxied: true},
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(records) != 1 || records[0].IP != "192.0.2.1" {
		t.Fatalf("records wrong: %+v", records)
	}
	if len(scanner.scannedIPs) != 1 || scanner.scannedIPs[0] != "192.0.2.1" {
		t.Fatalf("scanned set wrong: %v", scanner.scannedIPs)
	}
	if len(notes) != 0 {
		t.Fatalf("unexpected notes: %v", notes)
	}
}

func TestLanePerIPFailSoft(t *testing.T) {
	scanner := &fakeScanner{available: true, err: errors.New("deadline tripped")}
	lane := &Lane{
		Enabled: true,
		Scanner: scanner,
		MaxIPs:  25,
	}
	_, notes, err := lane.Run(context.Background(), []IPCandidate{
		{IP: "192.0.2.1", Class: "customer"},
	})
	if err != nil {
		t.Fatalf("per-IP failure must be soft: %v", err)
	}
	if len(notes) != 1 || !strings.Contains(notes[0], "failed") {
		t.Fatalf("failure note missing: %v", notes)
	}
}

func contains(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

func containsInt(values []int, want int) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}
