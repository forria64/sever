package extract

import (
	"regexp"
	"unicode/utf8"
)

// countedSkipWindow bounds how many unique hits beyond the cap each
// extractor tallies as skipped. The tally is a bounded sample: once the
// window fills, the scan stops instead of walking a hostile body without
// limit or growing the dedup state unbounded.
const countedSkipWindow = 256

// forEachMatch calls fn for each match of re in text in order without
// materializing the full match slice. fn returns false to stop the scan.
// Match group offsets are absolute indexes into text.
func forEachMatch(re *regexp.Regexp, text string, fn func(loc []int) bool) {
	offset := 0
	for offset <= len(text) {
		loc := re.FindStringSubmatchIndex(text[offset:])
		if loc == nil {
			return
		}
		for i, index := range loc {
			if index >= 0 {
				loc[i] = offset + index
			}
		}
		if !fn(loc) {
			return
		}
		if loc[1] == loc[0] {
			_, size := utf8.DecodeRuneInString(text[loc[1]:])
			if size <= 0 {
				return
			}
			offset = loc[1] + size
			continue
		}
		offset = loc[1]
	}
}
