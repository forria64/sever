package extract

import "regexp"

// ID shape names stored in the id_shapes table.
const (
	IDShapeUUIDv7     = "uuidv7"
	IDShapeULID       = "ulid"
	IDShapeSequential = "sequential"
)

// IDShapeHit is one observed identifier shape and optional prefix.
type IDShapeHit struct {
	Shape  string
	Prefix string
}

// UUIDPattern matches a canonical UUID spelling for body normalization.
var UUIDPattern = regexp.MustCompile(
	`\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b`)

var (
	ulidPattern = regexp.MustCompile(`\b[0-7][0-9A-HJKMNP-TV-Za-hjkmnp-tv-z]{25}\b`)
	// Sequential IDs require a path position and five to ten
	// digits: shorter path numbers are years, counts, or page
	// indexes far more often than identifiers, and free-text or
	// query-value numbers are not path evidence at all.
	sequentialPattern = regexp.MustCompile(`(?:^|/)([0-9]{5,10})(?:/|$)`)
)

// ExtractIDShapes recognizes UUIDv7, ULID, and decimal sequential ID
// shapes in text. UUIDv7 prefixes keep only the first eight hex digits;
// full values are never returned.
func ExtractIDShapes(text string) []IDShapeHit {
	var hits []IDShapeHit
	seen := map[string]bool{}
	add := func(shape, prefix string) {
		key := shape + "\x00" + prefix
		if seen[key] {
			return
		}
		seen[key] = true
		hits = append(hits, IDShapeHit{Shape: shape, Prefix: prefix})
	}
	for _, match := range UUIDPattern.FindAllString(text, -1) {
		if len(match) >= 15 && match[14] == '7' {
			add(IDShapeUUIDv7, match[:8])
		}
	}
	for range ulidPattern.FindAllString(text, -1) {
		add(IDShapeULID, "")
	}
	for range sequentialPattern.FindAllString(text, -1) {
		add(IDShapeSequential, "")
	}
	return hits
}
