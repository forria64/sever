package extract

import (
	"regexp"
)

// countedSkipWindow bounds how many unique hits beyond the cap each
// extractor tallies as skipped. The tally is a bounded sample: once the
// window fills, the scan stops instead of walking a hostile body without
// limit or growing the dedup state unbounded.
const countedSkipWindow = 256

// forEachMatch calls fn for each match of re in text in order. fn
// returns false to stop delivering matches. Running the regex over the
// whole text keeps anchors and word boundaries anchored to the real
// input instead of an artificial slice start.
func forEachMatch(re *regexp.Regexp, text string, fn func(loc []int) bool) {
	for _, loc := range re.FindAllStringSubmatchIndex(text, -1) {
		if !fn(loc) {
			return
		}
	}
}
