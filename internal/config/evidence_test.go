package config

import "testing"

func TestEvidenceConfigDefaults(t *testing.T) {
	cfg, err := LoadDefault()
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Discovery.ScopeSeedResolution || !cfg.Surface.SpecProbeEnabled {
		t.Fatal("evidence feature defaults must be enabled")
	}
	if cfg.Surface.SpecBodyMaxBytes <= 0 || cfg.Surface.MaxHeadersPerPage <= 0 ||
		cfg.Surface.MaxSpecRoutes <= 0 {
		t.Fatalf("evidence limits missing: %+v", cfg.Surface)
	}
	cfg.Surface.SpecBodyMaxBytes = 0
	if err := cfg.Validate(); err == nil {
		t.Fatal("zero spec_body_max_bytes must fail validation")
	}
}
