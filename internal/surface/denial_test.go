package surface

import (
	"net/http"
	"regexp"
	"testing"

	"github.com/forria64/sever/internal/signatures"
)

func TestClassifyDenialConjunction(t *testing.T) {
	sets := &signatures.Sets{DenialShapes: []signatures.DenialShape{
		{
			Name:         "edge-403",
			StatusCodes:  []int{403},
			HeaderValues: []string{"server: awselb"},
		},
		{
			Name:         "timeout-shape",
			ErrorRegexes: []*regexp.Regexp{regexp.MustCompile("context deadline exceeded")},
		},
	}}
	headers := http.Header{}
	headers.Set("Server", "awselb/2.0")
	if got := ClassifyDenial(403, headers, nil, "", sets); got != "edge-403" {
		t.Fatalf("matched shape = %q, want edge-403", got)
	}
	if got := ClassifyDenial(200, headers, nil, "", sets); got != "" {
		t.Fatalf("status mismatch must not match: %q", got)
	}
	if got := ClassifyDenial(403, http.Header{}, nil, "", sets); got != "" {
		t.Fatalf("missing fingerprint must not match: %q", got)
	}
	if got := ClassifyDenial(0, nil, nil, "Get: context deadline exceeded", sets); got != "timeout-shape" {
		t.Fatalf("transport shape = %q, want timeout-shape", got)
	}
}

func TestClassifyDenialNilSets(t *testing.T) {
	if got := ClassifyDenial(403, nil, nil, "", nil); got != "" {
		t.Fatalf("nil sets matched %q", got)
	}
}

// TestClassifyDenialHeaderNameAndBodyClasses pins the two signal
// classes the conjunction test does not exercise: a header-name
// fingerprint (presence, not value) and a body-regex fingerprint on an
// empty body (the status-only empty-denial shape).
func TestClassifyDenialHeaderNameAndBodyClasses(t *testing.T) {
	sets := &signatures.Sets{DenialShapes: []signatures.DenialShape{
		{
			Name:        "challenge",
			StatusCodes: []int{401},
			HeaderNames: []string{"X-Auth-Challenge"},
		},
		{
			Name:        "http-404-empty",
			StatusCodes: []int{404},
			BodyRegexes: []*regexp.Regexp{regexp.MustCompile(`^$`)},
		},
	}}
	headers := http.Header{}
	headers.Set("X-Auth-Challenge", "abc123")
	if got := ClassifyDenial(401, headers, []byte("body"), "", sets); got != "challenge" {
		t.Fatalf("header-name fingerprint = %q, want challenge", got)
	}
	if got := ClassifyDenial(404, http.Header{}, []byte(""), "", sets); got != "http-404-empty" {
		t.Fatalf("empty-body 404 = %q, want http-404-empty", got)
	}
	if got := ClassifyDenial(404, http.Header{}, []byte("not empty"), "", sets); got != "" {
		t.Fatalf("non-empty body matched empty shape: %q", got)
	}
}
