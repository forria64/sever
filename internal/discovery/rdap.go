package discovery

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/forria64/sever/internal/fetch"
)

// RDAPResult is the fail-soft registration lookup outcome.
type RDAPResult struct {
	Registrar string
	Created   string
	Expires   string
	Error     string
}

// RunRDAP performs the single keyless RDAP lookup via rdap.org. Every
// failure mode degrades to "not available", never an error.
func RunRDAP(ctx context.Context, httpClient *http.Client, target string) RDAPResult {
	endpoint := "https://rdap.org/domain/" + url.PathEscape(target)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return RDAPResult{Error: fmt.Sprintf("building request: %v", err)}
	}
	req.Header.Set("User-Agent", enumUserAgent)
	req.Header.Set("Accept", "application/rdap+json")

	res, err := fetch.DoRaw(httpClient, req, maxScrapeBodyBytes)
	if err != nil {
		return RDAPResult{Error: fmt.Sprintf("request: %v", err)}
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode == http.StatusNotFound {
		return RDAPResult{}
	}
	if res.StatusCode != http.StatusOK {
		return RDAPResult{Error: fmt.Sprintf("status %d", res.StatusCode)}
	}

	body, err := io.ReadAll(io.LimitReader(res.Body, maxScrapeBodyBytes))
	if err != nil {
		return RDAPResult{Error: fmt.Sprintf("body: %v", err)}
	}
	var payload struct {
		Events []struct {
			EventAction string `json:"eventAction"`
			EventDate   string `json:"eventDate"`
		} `json:"events"`
		Entities []struct {
			Roles []string `json:"roles"`
			VCard any      `json:"vcardArray"`
		} `json:"entities"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return RDAPResult{Error: fmt.Sprintf("decoding: %v", err)}
	}

	result := RDAPResult{}
	for _, event := range payload.Events {
		switch event.EventAction {
		case "registration":
			result.Created = event.EventDate
		case "expiration":
			result.Expires = event.EventDate
		}
	}
	for _, entity := range payload.Entities {
		if containsRole(entity.Roles, "registrar") {
			if name := vCardName(entity.VCard); name != "" {
				result.Registrar = name
			}
			break
		}
	}
	return result
}

func containsRole(roles []string, want string) bool {
	for _, role := range roles {
		if strings.EqualFold(role, want) {
			return true
		}
	}
	return false
}

// vCardName extracts the fn property from a vcardArray payload.
func vCardName(vcard any) string {
	arr, ok := vcard.([]any)
	if !ok || len(arr) < 2 {
		return ""
	}
	properties, ok := arr[1].([]any)
	if !ok {
		return ""
	}
	for _, property := range properties {
		fields, ok := property.([]any)
		if !ok || len(fields) < 4 {
			continue
		}
		if name, ok := fields[0].(string); ok && name == "fn" {
			if value, ok := fields[3].(string); ok {
				return value
			}
		}
	}
	return ""
}
