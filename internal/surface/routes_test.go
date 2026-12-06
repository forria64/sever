package surface

import "testing"

// TestExtractRoutesRejectsNonPathLiterals pins the live-target case:
// SVG path data from icons and minified code fragments matched by the
// framework heuristics must never become routes.
func TestExtractRoutesRejectsNonPathLiterals(t *testing.T) {
	body := []byte(`path:"M10.083 4.248a2.322 2.322 0 0 0-.392-.787"` +
		` path:"/shop/:category"` +
		` path:"` + longCodeFragment() + `"`)
	hits := ExtractRoutes(body, "", 100)

	if len(hits) != 1 {
		t.Fatalf("hits = %+v, want the one path-shaped route", hits)
	}
	if hits[0].Route != "/shop/:category" {
		t.Fatalf("non-path route accepted: %+v", hits[0])
	}
}

func longCodeFragment() string {
	fragment := "/t);return new Qi(e)"
	for i := 0; i < 40; i++ {
		fragment += ".path.toString(),ji.isDocumentKey"
	}
	return fragment
}
