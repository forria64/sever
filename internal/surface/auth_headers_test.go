package surface

import (
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/forria64/sever/internal/signatures"
)

// shippedSurfaceSets loads the embedded signature tables through the
// real loader so the auth-header regexes are tested as shipped.
func shippedSurfaceSets(t *testing.T) *signatures.Sets {
	t.Helper()
	files, err := signatures.BaseFiles()
	if err != nil {
		t.Fatalf("BaseFiles: %v", err)
	}
	base := filepath.Join(t.TempDir(), "base")
	if err := os.MkdirAll(base, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, file := range files {
		if err := os.WriteFile(filepath.Join(base, file.Name), file.Content, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	sets, err := signatures.Load(base, t.TempDir(), io.Discard)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	return sets
}

// TestExtractAuthHeaderHintsRejectsNoise pins the live-target false
// positives: a bare signature string and Next.js's revalidation token
// header are not auth header hints, while explicit signed-request
// headers and auth header literals still surface.
func TestExtractAuthHeaderHintsRejectsNoise(t *testing.T) {
	sets := shippedSurfaceSets(t)
	noise := []byte(`const cache = "x-next-revalidate-tag-token"; const bare = "signature";`)
	if names := ExtractAuthHeaderHints(noise, sets, 100); len(names) != 0 {
		t.Fatalf("noise headers extracted: %v", names)
	}
	set := []byte(`xhr.setRequestHeader("signature", value);`)
	if names := ExtractAuthHeaderHints(set, sets, 100); len(names) != 1 || names[0] != "signature" {
		t.Fatalf("signed-request set header = %v, want signature", names)
	}
	literal := []byte(`const headers = {"X-CSRF-Token": token};`)
	if names := ExtractAuthHeaderHints(literal, sets, 100); len(names) != 1 || names[0] != "x-csrf-token" {
		t.Fatalf("literal auth header = %v, want x-csrf-token", names)
	}
}
