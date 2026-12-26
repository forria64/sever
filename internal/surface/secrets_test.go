package surface

import (
	"regexp"
	"testing"

	"github.com/forria64/sever/internal/signatures"
)

// testSecretSets builds a minimal secret set with one shape per
// confidence grade.
func testSecretSets() *signatures.Sets {
	return &signatures.Sets{
		Secrets: []signatures.Secret{
			{Name: "github_token", Pattern: regexp.MustCompile(`ghp_[A-Za-z0-9]{20,}`), Confidence: signatures.ConfidenceFixed},
			{Name: "jwt", Pattern: regexp.MustCompile(`eyJ[A-Za-z0-9_-]{10,}`), Confidence: signatures.ConfidenceSpeculative},
			{Name: "internal_marker", Pattern: regexp.MustCompile(`INTMARK-[A-Za-z0-9]{8,}`),
				Confidence: signatures.ConfidenceLikely},
		},
	}
}

// TestFindSecretsCarriesConfidence pins the confidence rule: the
// preview alone
// cannot tell a real token from a library placeholder, so every hit
// carries the signature's confidence grade into the record.
func TestFindSecretsCarriesConfidence(t *testing.T) {
	body := []byte(`token="ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ12" place="eyJhbGciOiJIUzI1NiJ9.payload.sig" ` +
		`ref="INTMARK-abcd1234"`)
	hits := FindSecrets(body, testSecretSets(), 25)
	byLabel := map[string]string{}
	for _, hit := range hits {
		byLabel[hit.Label] = hit.Confidence
	}
	if byLabel["github_token"] != signatures.ConfidenceFixed {
		t.Fatalf("github_token: got %q want fixed", byLabel["github_token"])
	}
	if byLabel["jwt"] != signatures.ConfidenceSpeculative {
		t.Fatalf("jwt: got %q want speculative", byLabel["jwt"])
	}
	if byLabel["internal_marker"] != signatures.ConfidenceLikely {
		t.Fatalf("internal_marker: got %q want likely", byLabel["internal_marker"])
	}
}
