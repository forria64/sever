package surface

import (
	"testing"

	"github.com/forria64/sever/internal/signatures"
)

// testDedupSets mirrors the shipped base table: the same dedup_param
// names the loader compiles from internal/signatures/base/dedup-params.toml.
func testDedupSets() *signatures.Sets {
	return &signatures.Sets{DedupParams: map[string]bool{
		"cmplz_region_redirect": true,
		"fbclid":                true,
		"gclid":                 true,
		"lang":                  true,
		"locale":                true,
	}}
}

// TestDedupKeyCollapsesLocaleVariants pins the live-target case: the
// cPanel login crawled in a dozen locale query variants must collapse
// to one dedup key so only the first variant is fetched.
func TestDedupKeyCollapsesLocaleVariants(t *testing.T) {
	base := "https://cpanel.example.com/"
	variants := []string{
		base,
		base + "?locale=ar",
		base + "?locale=de",
		base + "?locale=zh_tw",
		base + "?utm_source=links&utm_medium=menu",
		base + "?cmplz_region_redirect=true",
		base + "?locale=de&utm_source=menu",
	}
	keys := map[string]bool{}
	for _, variant := range variants {
		keys[dedupKey(variant, testDedupSets())] = true
	}
	if len(keys) != 1 {
		t.Fatalf("variants produced %d dedup keys: %v", len(keys), keys)
	}
}

// TestDedupKeyKeepsMeaningfulParams pins that non-dedup query
// parameters survive: paginated or filtered pages stay distinct.
func TestDedupKeyKeepsMeaningfulParams(t *testing.T) {
	first := dedupKey("https://shop.example.com/catalog?page=2", testDedupSets())
	second := dedupKey("https://shop.example.com/catalog?page=3", testDedupSets())
	if first == second {
		t.Fatalf("meaningful params collapsed: %q == %q", first, second)
	}
}
