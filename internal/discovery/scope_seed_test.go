package discovery

import (
	"strings"
	"testing"
)

func TestScopeSeedHosts(t *testing.T) {
	seeds := ScopeSeedHosts([]string{"API.example.com", " example.com ", "api.example.com"}, "example.com")
	if len(seeds) != 2 {
		t.Fatalf("seeds = %v, want 2", seeds)
	}
	if seeds[0] != "example.com" || seeds[1] != "api.example.com" {
		t.Fatalf("seeds = %v, want apex first then deduped host", seeds)
	}
	if got := ScopeSeedHosts(nil, ""); len(got) != 0 {
		t.Fatalf("empty seeds = %v", got)
	}
	if strings.TrimSpace(ScopeSeedHosts([]string{"a.example.com"}, "example.com")[0]) == "" {
		t.Fatal("apex seed empty")
	}
}
