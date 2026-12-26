package surface

import (
	"testing"

	"github.com/dop251/goja/parser"
	"github.com/forria64/sever/internal/signatures"
	"regexp"
)

func testCatSets() *signatures.Sets {
	return &signatures.Sets{Cats: []signatures.Cat{
		{Name: "cat", Pattern: regexp.MustCompile(`(?:🐱|🐈|😺|😸|😹|😻|😼|😽|🙀|😿|😾|🐾|🧶)`)},
	}}
}

// TestDetectCatsCountsMatches pins the count: each emoji occurrence
// accumulates into one row for the pattern.
func TestDetectCatsCountsMatches(t *testing.T) {
	body := []byte("hello 🐱 world 🐈 and 🐾 again 🐱")
	hits := DetectCats(body, testCatSets(), 100)
	if len(hits) != 1 || hits[0].Count != 4 {
		t.Fatalf("hits = %+v, want one cat row with count 4", hits)
	}
}

// TestDetectCatsNoMatchNil pins the empty case.
func TestDetectCatsNoMatchNil(t *testing.T) {
	if hits := DetectCats([]byte("no cats here"), testCatSets(), 100); hits != nil {
		t.Fatalf("hits = %+v, want nil", hits)
	}
	if hits := DetectCats([]byte("🐱"), nil, 100); hits != nil {
		t.Fatalf("nil set matched: %+v", hits)
	}
	if hits := DetectCats(nil, testCatSets(), 100); hits != nil {
		t.Fatalf("nil body matched: %+v", hits)
	}
}

// TestDetectCatsCapBoundsCount pins the per-body match cap: a body of
// ten thousand paw emoji reports the cap, not the flood.
func TestDetectCatsCapBoundsCount(t *testing.T) {
	body := make([]byte, 0, 4000)
	for i := 0; i < 1000; i++ {
		body = append(body, []byte("🐾")...)
	}
	hits := DetectCats(body, testCatSets(), 100)
	if len(hits) != 1 || hits[0].Count != 100 {
		t.Fatalf("hits = %+v, want the cap of 100", hits)
	}
}

var _ = parser.ParseFile
