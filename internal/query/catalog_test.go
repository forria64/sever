package query

import (
	"testing"
)

func TestCatalogCoversEverySectionOnce(t *testing.T) {
	sections := Sections()
	if len(sections) != 4 {
		t.Fatalf("catalog has %d sections, want 4", len(sections))
	}
	for _, name := range []string{"hosts", "ips", "summary", "logs"} {
		spec, ok := LookupSection(name)
		if !ok {
			t.Fatalf("section %q missing from catalog", name)
		}
		if spec.Label == "" || spec.Description == "" || spec.load == nil {
			t.Fatalf("section %q metadata incomplete: %+v", name, spec)
		}
	}
	summary, ok := LookupSection("summary")
	if !ok || summary.Name != "summary" || summary.load == nil {
		t.Fatalf("summary section missing or malformed: %+v ok=%v", summary, ok)
	}
	if summary.Label == "" || summary.Description == "" {
		t.Fatalf("summary metadata incomplete: %+v", summary)
	}
	aliased, ok := LookupSection("")
	if !ok || aliased.Name != "summary" {
		t.Fatalf("empty alias did not resolve summary: %+v ok=%v", aliased, ok)
	}
	if _, ok := LookupSection("subdomains"); ok {
		t.Fatal("legacy section must not resolve")
	}
}

func TestSectionsReturnsCopy(t *testing.T) {
	first := Sections()
	first[0].Name = "mutated"
	second := Sections()
	if second[0].Name == "mutated" {
		t.Fatal("Sections leaked internal slice")
	}
	if len(second) != len(sectionSpecs) {
		t.Fatalf("Sections length = %d, want %d", len(second), len(sectionSpecs))
	}
	for i := range second {
		got, want := second[i], sectionSpecs[i]
		if got.Name != want.Name || got.Label != want.Label ||
			got.Description != want.Description || got.SupportsQuery != want.SupportsQuery {
			t.Fatalf("Sections copy diverged at %d: got %+v want %+v", i, got, want)
		}
	}
}
