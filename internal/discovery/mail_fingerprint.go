package discovery

import (
	"github.com/forria64/sever/internal/signatures"
)

// FingerprintMailProviders matches MX sweep values against the
// signature mail fingerprints and returns the distinct provider names,
// first-match order preserved. A nil set or a sweep with no MX rows
// yields nothing: the function labels evidence it was handed, it never
// resolves DNS itself.
func FingerprintMailProviders(records []SweepRecord, sets *signatures.Sets) []string {
	if sets == nil || len(sets.MailFingerprints) == 0 {
		return nil
	}
	var providers []string
	seen := map[string]bool{}
	for _, record := range records {
		if record.RType != "MX" {
			continue
		}
		for _, fingerprint := range sets.MailFingerprints {
			if fingerprint.Pattern.MatchString(record.Value) && !seen[fingerprint.Name] {
				seen[fingerprint.Name] = true
				providers = append(providers, fingerprint.Name)
			}
		}
	}
	return providers
}
