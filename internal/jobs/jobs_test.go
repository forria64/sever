package jobs

import (
	"testing"

	"github.com/forria/sever/internal/gate"
)

func TestNormalizeDomain(t *testing.T) {
	cases := []struct {
		input   string
		want    string
		wantErr bool
	}{
		{"Example.COM", "example.com", false},
		{"example.com.", "example.com", false},
		{"sub.www.example.com", "example.com", false},
		{"www.EXAMPLE.com/path", "", true},
		{"", "", true},
		{"..", "", true},
		{"https://example.com", "", true},
	}
	for _, tc := range cases {
		got, err := NormalizeDomain(tc.input)
		if tc.wantErr {
			if err == nil {
				t.Fatalf("NormalizeDomain(%q) must fail", tc.input)
			}
			continue
		}
		if err != nil {
			t.Fatalf("NormalizeDomain(%q): %v", tc.input, err)
		}
		if string(got) != tc.want {
			t.Fatalf("NormalizeDomain(%q) = %q, want %q", tc.input, got, tc.want)
		}
	}
}

func TestSplitGateHosts(t *testing.T) {
	decisions := []gate.Decision{
		{Hostname: "shop.example.com", Class: gate.ClassCustomer, Action: gate.ActionFull},
		{Hostname: "docs.example.com", Class: gate.ClassPlatform, Action: gate.ActionLight},
		{Hostname: "edge.example.com", Class: gate.ClassProxy, Action: gate.ActionFull},
		{Hostname: "mystery.example.com", Class: gate.ClassUnknown, Action: gate.ActionNothing},
		{Hostname: "internal.example.com", Class: gate.ClassPrivate, Action: gate.ActionRecord},
	}
	full, light := splitGateHosts(decisions, true)
	if len(full) != 2 || len(light) != 1 {
		t.Fatalf("split wrong: full %v light %v", full, light)
	}
	if full[0] != "shop.example.com" || full[1] != "edge.example.com" {
		t.Fatalf("full set wrong: %v", full)
	}
	// Light tier off: platform hosts join the nothing bucket.
	full, light = splitGateHosts(decisions, false)
	if len(full) != 2 || len(light) != 0 {
		t.Fatalf("light-tier-off split wrong: full %v light %v", full, light)
	}
}

// TestIsPrivateString pins the lane-C eligibility wiring: parse errors
// read as not-private (fail-closed, scan nothing), and documentation
// ranges stay attributable.
func TestIsPrivateString(t *testing.T) {
	if !isPrivateString("10.1.2.3") {
		t.Fatal("10.x must be private")
	}
	if isPrivateString("192.0.2.5") {
		t.Fatal("documentation range must not be private")
	}
}

// TestDropDormant pins the resumption rule: hostnames carrying
// the dormant marker never re-crawl, marker matching is
// case-insensitive, and an empty dormant map keeps the list untouched.
func TestDropDormant(t *testing.T) {
	hosts := []string{"shop.example.com", "hu.example.com"}
	kept := dropDormant(hosts, map[string]bool{"hu.example.com": true})
	if len(kept) != 1 || kept[0] != "shop.example.com" {
		t.Fatalf("dormant host not dropped: %v", kept)
	}
	kept = dropDormant(hosts, nil)
	if len(kept) != 2 {
		t.Fatalf("empty dormant map must keep all: %v", kept)
	}
}

// TestIsNXDomainErrorText pins the dormant classification of crawl
// fetch errors: DNS absence reads as dormant, transport failures do
// not.
func TestIsNXDomainErrorText(t *testing.T) {
	for _, text := range []string{
		"fetching https://hu.example.com/: dial tcp: lookup hu.example.com: no such host",
		"resolve name: kind 1: nxdomain",
	} {
		if !isNXDomainErrorText(text) {
			t.Fatalf("%q must classify as DNS absence", text)
		}
	}
	for _, text := range []string{
		"fetching https://x.example.com/: context deadline exceeded",
		"fetching https://x.example.com/: server misbehaving",
		"",
	} {
		if isNXDomainErrorText(text) {
			t.Fatalf("%q must not classify as DNS absence", text)
		}
	}
}

func TestClassOfHost(t *testing.T) {
	decisions := []gate.Decision{
		{Hostname: "Shop.Example.com", Class: gate.ClassCustomer},
	}
	if classOfHost("shop.example.com", decisions) != gate.ClassCustomer {
		t.Fatal("hostname match must be case-insensitive")
	}
	if classOfHost("other.example.com", decisions) != gate.ClassUnknown {
		t.Fatal("unknown host must classify unknown")
	}
}
