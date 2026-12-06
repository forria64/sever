package takeover

import (
	"context"
	"testing"

	"github.com/forria/sever/internal/signatures"
)

func attribution() []signatures.AttributionEntry {
	return []signatures.AttributionEntry{
		{
			Name:           "Azure",
			CNAMESuffix:    "azurewebsites.net",
			Fingerprints:   []string{"404 Web Site not found."},
			NXDomain:       true,
			Classification: signatures.ClassificationPlatform,
			Viability:      signatures.ViabilityViable,
		},
		{
			Name:           "GitHub Pages",
			CNAMESuffix:    "github.io",
			Fingerprints:   []string{"There isn't a GitHub Pages site here."},
			Classification: signatures.ClassificationPlatform,
			Viability:      signatures.ViabilityViable,
		},
		{
			Name:           "Ngrok",
			CNAMESuffix:    "ngrok.io",
			Classification: signatures.ClassificationPlatform,
			Viability:      signatures.ViabilityFuzzy,
		},
	}
}

func confirmer() *Confirmer {
	return &Confirmer{Sets: &signatures.Sets{Attribution: attribution()}}
}

// An nxdomain candidate records DNS-absence evidence without needing a
// GET (the client is nil: a GET would panic and fail the test). The
// entry's own nxdomain flag is irrelevant: the typed DNS fact alone
// kills the GET.
func TestNXDomainCandidateRecordsAbsenceWithoutGET(t *testing.T) {
	result, err := confirmer().ConfirmOne(context.Background(), Candidate{
		Hostname:    "app.example.com",
		CNAMETarget: "dangling.azurewebsites.net",
		NXDomain:    true,
	})
	if err != nil {
		t.Fatalf("ConfirmOne: %v", err)
	}
	if result.Service != "Azure" {
		t.Fatalf("service: got %q want Azure", result.Service)
	}
	if result.Evidence != "cname target NXDOMAIN" {
		t.Fatalf("evidence: got %q", result.Evidence)
	}
	if result.Confirmed {
		t.Fatal("confirmed must stay false for DNS-absence evidence")
	}
	if result.Viability != string(signatures.ViabilityViable) {
		t.Fatalf("viability: got %q", result.Viability)
	}
}

// A viable entry whose candidate typed NXDOMAIN skips the GET even
// though the entry does not carry the nxdomain flag: the hostname
// cannot resolve, so the fetch is a guaranteed failure.
func TestNXDomainCandidateSkipsGETWithoutEntryFlag(t *testing.T) {
	result, err := confirmer().ConfirmOne(context.Background(), Candidate{
		Hostname:    "app.example.com",
		CNAMETarget: "dangling.github.io",
		NXDomain:    true,
	})
	if err != nil {
		t.Fatalf("ConfirmOne: %v", err)
	}
	if result.Service != "GitHub Pages" {
		t.Fatalf("service: got %q want GitHub Pages", result.Service)
	}
	if result.Evidence != "cname target NXDOMAIN" {
		t.Fatalf("evidence: got %q", result.Evidence)
	}
	if result.Confirmed {
		t.Fatal("confirmed must stay false for DNS-absence evidence")
	}
}

// An attribution-only entry (no fingerprints, no nxdomain flag) never
// becomes a confirmation result at all: the gate classifies it, the
// takeover slice records nothing - per the import policy.
func TestAttributionOnlyEntryYieldsBareResult(t *testing.T) {
	for _, nx := range []bool{false, true} {
		result, err := confirmer().ConfirmOne(context.Background(), Candidate{
			Hostname:    "tunnel.example.com",
			CNAMETarget: "custom.ngrok.io",
			NXDomain:    nx,
		})
		if err != nil {
			t.Fatalf("ConfirmOne(nx=%v): %v", nx, err)
		}
		if result.Service != "" || result.Confirmed || result.Evidence != "" {
			t.Fatalf("nx=%v: attribution-only entry must stay bare, got %+v", nx, result)
		}
	}
}

// No matching entry: bare result, no service, no evidence.
func TestUnmatchedTargetYieldsBareResult(t *testing.T) {
	result, err := confirmer().ConfirmOne(context.Background(), Candidate{
		Hostname:    "x.example.com",
		CNAMETarget: "unknown.example.net",
	})
	if err != nil {
		t.Fatalf("ConfirmOne: %v", err)
	}
	if result.Service != "" || result.Evidence != "" || result.Confirmed {
		t.Fatalf("bare result expected, got %+v", result)
	}
}
