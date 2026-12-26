package surface

import (
	"net/http"
	"strings"

	"github.com/forria64/sever/internal/signatures"
)

// ClassifyDenial matches a response or transport error against the
// signature denial shapes. A shape matches when every populated signal
// class matches: status when present, plus at least one fingerprint
// class (header names/values, body regexes, or error regexes).
//
// denialHeaderWindow bounds the header text fed to header-value
// matching: response headers are attacker-controlled and unbounded,
// and the matchers are substring-based, so truncation loses nothing.
const denialHeaderWindow = 64

func ClassifyDenial(
	status int, headers http.Header, body []byte, errorText string, sigs *signatures.Sets,
) string {
	if sigs == nil || len(sigs.DenialShapes) == 0 {
		return ""
	}
	headerText := strings.Join(HeaderLines(headers, denialHeaderWindow), "\n")
	bodyText := string(body)
	for _, shape := range sigs.DenialShapes {
		if len(shape.StatusCodes) > 0 && !containsInt(shape.StatusCodes, status) {
			continue
		}
		fingerprint := false
		for _, name := range shape.HeaderNames {
			if len(headers.Values(name)) > 0 {
				fingerprint = true
				break
			}
		}
		if !fingerprint {
			for _, value := range shape.HeaderValues {
				if strings.Contains(headerText, value) {
					fingerprint = true
					break
				}
			}
		}
		if !fingerprint {
			for _, pattern := range shape.BodyRegexes {
				if pattern.MatchString(bodyText) {
					fingerprint = true
					break
				}
			}
		}
		if !fingerprint && errorText != "" {
			for _, pattern := range shape.ErrorRegexes {
				if pattern.MatchString(errorText) {
					fingerprint = true
					break
				}
			}
		}
		if !fingerprint {
			continue
		}
		return shape.Name
	}
	return ""
}

func containsInt(values []int, target int) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}
