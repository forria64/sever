package server

import (
	"strings"
	"testing"
)

func TestRenderSummaryShape(t *testing.T) {
	h := newHarness(t)
	_, _, err := h.server.probe(t.Context(), nil, probeInput{Domain: "example.com"})
	if err != nil {
		t.Fatalf("probe: %v", err)
	}
	_, out, err := h.server.viewTarget(t.Context(), nil, viewTargetInput{
		Domain: "example.com", Section: "summary",
	})
	if err != nil {
		t.Fatalf("view summary: %v", err)
	}
	for key := range map[string]bool{
		"domain": true, "subdomains": true, "urls": true,
		"pages": true, "ips": true, "run_id": true, "state": true,
	} {
		if _, present := out[key]; !present {
			t.Fatalf("summary key %q missing: %v", key, out)
		}
	}
}

func TestSectionEnumeration(t *testing.T) {
	h := newHarness(t)
	_, _, err := h.server.probe(t.Context(), nil, probeInput{Domain: "example.com"})
	if err != nil {
		t.Fatalf("probe: %v", err)
	}
	sections := []string{
		"subdomains", "urls", "dns", "ips", "pages", "docs", "bundles",
		"endpoints", "secrets", "maps", "routes", "deps", "forms",
		"fields", "versions", "pulse", "takeover", "ports", "mail", "cves",
	}
	for _, section := range sections {
		_, _, err := h.server.viewTarget(t.Context(), nil, viewTargetInput{
			Domain: "example.com", Section: section, Limit: 5,
		})
		if err != nil {
			t.Fatalf("section %s: %v", section, err)
		}
	}
}

func TestUnknownSectionFails(t *testing.T) {
	h := newHarness(t)
	_, _, err := h.server.viewTarget(t.Context(), nil, viewTargetInput{
		Domain: "example.com", Section: "wallet",
	})
	if err == nil || !strings.Contains(err.Error(), "unknown section") {
		t.Fatalf("wrong error: %v", err)
	}
}

func TestLimitCapEnforced(t *testing.T) {
	h := newHarness(t)
	if h.cfg.Storage.MaxSectionRecords <= 0 {
		t.Fatal("config cap must be positive")
	}
	// The view handler clamps limit to the storage cap; verify through
	// a crafted input beyond it.
	_, _, err := h.server.viewTarget(t.Context(), nil, viewTargetInput{
		Domain: "example.com", Section: "subdomains",
		Limit: h.cfg.Storage.MaxSectionRecords * 10,
	})
	if err != nil {
		t.Fatalf("oversized limit must clamp, not fail: %v", err)
	}
}

func TestClearAllSemantics(t *testing.T) {
	h := newHarness(t)
	if _, _, err := h.server.probe(t.Context(), nil, probeInput{Domain: "a.example.com"}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := h.server.probe(t.Context(), nil, probeInput{Domain: "b.example.com"}); err != nil {
		t.Fatal(err)
	}
	_, out, err := h.server.clearTargets(t.Context(), nil, clearTargetsInput{
		Domain: "all", Confirm: true,
	})
	if err != nil {
		t.Fatalf("clear all: %v", err)
	}
	deleted, ok := out["deleted"]
	if !ok {
		t.Fatalf("deleted key missing: %v", out)
	}
	deletedList, ok := deleted.([]string)
	if !ok {
		t.Fatalf("deleted type wrong: %T", deleted)
	}
	// Both probe inputs promote to the same apex via PSL, so exactly
	// one database exists.
	if len(deletedList) != 1 || deletedList[0] != "example.com" {
		t.Fatalf("clear-all deleted wrong set: %v", deletedList)
	}
	domains, err := h.st.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(domains) != 0 {
		t.Fatalf("clear-all left databases: %v", domains)
	}
}
