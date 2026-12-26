package surface

import (
	"github.com/forria64/sever/internal/signatures"
)

// CatHit is one cat sighting: the pattern name and the match count in
// the scanned content.
type CatHit struct {
	Name  string
	Count int
}

// DetectCats matches the signature cat patterns over page content.
// The cat is data, not logic: the table declares what counts as a
// sighting and this counts the matches.
func DetectCats(body []byte, sets *signatures.Sets, max int) []CatHit {
	if sets == nil || len(sets.Cats) == 0 || len(body) == 0 {
		return nil
	}
	var hits []CatHit
	for _, cat := range sets.Cats {
		count := len(cat.Pattern.FindAll(body, max))
		if count > 0 {
			hits = append(hits, CatHit{Name: cat.Name, Count: count})
		}
	}
	return hits
}
