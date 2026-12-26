package ip

import (
	"net/netip"
	"testing"
)

func TestHostsInPrefixHonorsLongPrefixes(t *testing.T) {
	tests := []struct {
		name   string
		prefix string
		count  int
		first  string
		last   string
	}{
		{"ipv4 slash25", "192.0.2.128/25", 128, "192.0.2.128", "192.0.2.255"},
		{"ipv4 slash32", "192.0.2.5/32", 1, "192.0.2.5", "192.0.2.5"},
		{"ipv6 slash128", "2001:db8::5/128", 1, "2001:db8::5", "2001:db8::5"},
		{"ipv6 slash127", "2001:db8::4/127", 2, "2001:db8::4", "2001:db8::5"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			prefix := netip.MustParsePrefix(test.prefix)
			got := hostsInPrefix(prefix)
			if len(got) != test.count {
				t.Fatalf("host count %d, want %d", len(got), test.count)
			}
			if got[0] != test.first || got[len(got)-1] != test.last {
				t.Fatalf("hosts = %q..%q, want %q..%q",
					got[0], got[len(got)-1], test.first, test.last)
			}
		})
	}
}
