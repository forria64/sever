package discovery

import (
	"testing"

	"github.com/forria64/sever/internal/signatures"
	"regexp"
)

func testMailSets() *signatures.Sets {
	return &signatures.Sets{
		MailFingerprints: []signatures.MailFingerprint{
			{Name: "google-workspace",
				Pattern: regexp.MustCompile(`(?i)(\.|^)google\.com$`)},
			{Name: "microsoft-365",
				Pattern: regexp.MustCompile(`(?i)(\.|^)mail\.protection\.outlook\.com$`)},
			{Name: "proofpoint",
				Pattern: regexp.MustCompile(`(?i)(\.|^)pphosted\.com$`)},
		},
	}
}

// TestFingerprintMailProvidersMatchesSuffixes pins the suffix match:
// an exchange host under the provider's domain names the provider.
func TestFingerprintMailProvidersMatchesSuffixes(t *testing.T) {
	records := []SweepRecord{
		{Owner: "example.com", RType: "MX", Value: "aspmx.l.google.com"},
		{Owner: "example.com", RType: "MX", Value: "mail.protection.outlook.com"},
	}
	providers := FingerprintMailProviders(records, testMailSets())
	if len(providers) != 2 {
		t.Fatalf("providers = %v, want two distinct matches", providers)
	}
	if providers[0] != "google-workspace" || providers[1] != "microsoft-365" {
		t.Fatalf("wrong providers: %v", providers)
	}
}

// TestFingerprintMailProvidersIgnoresOtherTypes pins the type filter:
// A and TXT records never name providers, only MX rows do.
func TestFingerprintMailProvidersIgnoresOtherTypes(t *testing.T) {
	records := []SweepRecord{
		{Owner: "example.com", RType: "A", Value: "aspmx.l.google.com"},
		{Owner: "example.com", RType: "TXT", Value: "mail.protection.outlook.com"},
	}
	if providers := FingerprintMailProviders(records, testMailSets()); providers != nil {
		t.Fatalf("non-MX rows matched: %v", providers)
	}
}

// TestFingerprintMailProvidersDeduplicates pins that five MX rows on
// one provider collapse to a single label.
func TestFingerprintMailProvidersDeduplicates(t *testing.T) {
	records := []SweepRecord{
		{Owner: "example.com", RType: "MX", Value: "mx0a-001.pphosted.com"},
		{Owner: "example.com", RType: "MX", Value: "mx0b-001.pphosted.com"},
		{Owner: "example.com", RType: "MX", Value: "mxa-001.gslb.pphosted.com"},
	}
	providers := FingerprintMailProviders(records, testMailSets())
	if len(providers) != 1 || providers[0] != "proofpoint" {
		t.Fatalf("providers = %v, want one proofpoint label", providers)
	}
}

// TestFingerprintMailProvidersNilSafe pins the nil-set no-op.
func TestFingerprintMailProvidersNilSafe(t *testing.T) {
	records := []SweepRecord{{Owner: "example.com", RType: "MX", Value: "aspmx.l.google.com"}}
	if providers := FingerprintMailProviders(records, nil); providers != nil {
		t.Fatalf("nil set matched: %v", providers)
	}
}
