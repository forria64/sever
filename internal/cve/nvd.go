package cve

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/forria64/sever/internal/fetch"
)

// HTTP constants for the enrichment and advisory reads (hardcoded
// laws): the default per-request timeout, the CIRCL/KEV feed timeout,
// and the response body cap. NVD's timeout is the one configurable
// outlier because it is the slowest and most-paced endpoint.
const (
	defaultHTTPTimeout   = 15 * time.Second
	circlHTTPTimeout     = 20 * time.Second
	maxAdvisoryBodyBytes = 32 << 20
)

// keywordPhrase turns a product token into the descriptive phrase the
// keyword search backends match against CVE descriptions: lowercased,
// with underscore and dash runs joined as single spaces. Stored tokens
// are identifiers, not queries; only the query boundary normalizes.
// OSV package lookups do not pass through here: npm package names are
// exact identifiers, not phrases.
func keywordPhrase(product string) string {
	var builder strings.Builder
	afterSeparator := false
	for _, r := range strings.ToLower(product) {
		if r == '_' || r == '-' {
			afterSeparator = true
			continue
		}
		if afterSeparator {
			afterSeparator = false
			if builder.Len() > 0 {
				builder.WriteByte(' ')
			}
		}
		builder.WriteRune(r)
	}
	return builder.String()
}

// nvdSearch performs the paced NVD keyword search with bounded
// pagination. 403/429 degrades to a named error result.
func (p *Passer) nvdSearch(ctx context.Context, keyword string) ([]advisory, error) {
	const nvdResultsPerPage = 2000
	const nvdMaxPages = 5
	base := p.NVDBase
	if base == "" {
		base = "https://services.nvd.nist.gov/rest/json/cves/2.0"
	}
	type nvdResponse struct {
		TotalResults    int `json:"totalResults"`
		Vulnerabilities []struct {
			CVE struct {
				ID           string `json:"id"`
				Published    string `json:"published"`
				Descriptions []struct {
					Lang  string `json:"lang"`
					Value string `json:"value"`
				} `json:"descriptions"`
				Metrics struct {
					CVSSMetricV31 []struct {
						CVSSData struct {
							BaseScore float64 `json:"baseScore"`
						} `json:"cvssData"`
					} `json:"cvssMetricV31"`
					CVSSMetricV30 []struct {
						CVSSData struct {
							BaseScore float64 `json:"baseScore"`
						} `json:"cvssData"`
					} `json:"cvssMetricV30"`
					CVSSMetricV2 []struct {
						CVSSData struct {
							BaseScore float64 `json:"baseScore"`
						} `json:"cvssData"`
					} `json:"cvssMetricV2"`
				} `json:"metrics"`
				Configurations nvdConfigurations `json:"configurations"`
				Affected       []cnaAffected     `json:"affected"`
				Containers     struct {
					ADP []struct {
						Configurations nvdConfigurations `json:"configurations"`
					} `json:"adp"`
				} `json:"containers"`
			} `json:"cve"`
		} `json:"vulnerabilities"`
	}
	var records []advisory
	collected := 0
	for page := 0; page < nvdMaxPages; page++ {
		if p.NVDPace > 0 {
			if err := sleepCtx(ctx, p.NVDPace); err != nil {
				return nil, err
			}
		}
		endpoint := fmt.Sprintf("%s?keywordSearch=%s&resultsPerPage=%d&startIndex=%d",
			base, urlQueryEscape(keywordPhrase(keyword)), nvdResultsPerPage,
			page*nvdResultsPerPage)
		body, err := p.getJSON(ctx, endpoint, p.NVDTimeout)
		if err != nil {
			return nil, fmt.Errorf("nvd: %w", err)
		}
		var payload nvdResponse
		if err := json.Unmarshal(body, &payload); err != nil {
			return nil, fmt.Errorf("nvd decode: %w", err)
		}
		if page > 0 && len(payload.Vulnerabilities) == 0 {
			break
		}
		for _, entry := range payload.Vulnerabilities {
			cveRecord := entry.CVE
			// Preferred metric order: v3.1, then v3.0, then v2. Records
			// carrying none score 0.0 and sort last.
			score := 0.0
			switch {
			case len(cveRecord.Metrics.CVSSMetricV31) > 0:
				score = cveRecord.Metrics.CVSSMetricV31[0].CVSSData.BaseScore
			case len(cveRecord.Metrics.CVSSMetricV30) > 0:
				score = cveRecord.Metrics.CVSSMetricV30[0].CVSSData.BaseScore
			case len(cveRecord.Metrics.CVSSMetricV2) > 0:
				score = cveRecord.Metrics.CVSSMetricV2[0].CVSSData.BaseScore
			}
			description := ""
			for _, descriptionRecord := range cveRecord.Descriptions {
				if descriptionRecord.Lang == "en" {
					description = descriptionRecord.Value
					break
				}
			}
			config := cveRecord.Configurations
			for _, adpRecord := range cveRecord.Containers.ADP {
				config = append(config, adpRecord.Configurations...)
			}
			records = append(records, advisory{
				ID:          cveRecord.ID,
				Sources:     []string{"nvd"},
				Published:   cveRecord.Published,
				CVSS:        score,
				Description: description,
				config:      config,
				cna:         cveRecord.Affected,
			})
		}
		collected += len(payload.Vulnerabilities)
		if len(payload.Vulnerabilities) < nvdResultsPerPage || collected >= payload.TotalResults {
			return records, nil
		}
		if page == nvdMaxPages-1 && p.Logger != nil {
			p.Logger.Warn("nvd result pages truncated",
				"total_results", payload.TotalResults, "fetched", collected)
		}
	}
	return records, nil
}

// circlSearch is the CIRCL fallback (keyless, less strict rate). The
// keyword is normalized into the same descriptive phrase as the NVD
// query so both backends see one token contract.
func (p *Passer) circlSearch(ctx context.Context, keyword string) ([]advisory, error) {
	base := p.CIRCLBase
	if base == "" {
		base = "https://cve.circl.lu/api"
	}
	endpoint := fmt.Sprintf("%s/search/%s", base, urlQueryEscape(keywordPhrase(keyword)))
	body, err := p.getJSON(ctx, endpoint, 20*time.Second)
	if err != nil {
		return nil, fmt.Errorf("circl: %w", err)
	}
	var payload []struct {
		ID        string  `json:"id"`
		Published string  `json:"Published"`
		Summary   string  `json:"summary"`
		CVSS      float64 `json:"cvss"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return nil, fmt.Errorf("circl decode: %w", err)
	}
	records := make([]advisory, 0, len(payload))
	for _, entry := range payload {
		records = append(records, advisory{
			ID:          entry.ID,
			Sources:     []string{"circl"},
			Published:   entry.Published,
			CVSS:        entry.CVSS,
			Description: entry.Summary,
		})
	}
	return records, nil
}

// getJSON performs one GET with a timeout and returns the body. The
// configured identity UA rides on every advisory and enrichment
// request: NVD is UA-sensitive and Go's default UA reads as a scanner.
func (p *Passer) getJSON(ctx context.Context, endpoint string, timeout time.Duration) ([]byte, error) {
	if timeout == 0 {
		timeout = defaultHTTPTimeout
	}
	requestCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(requestCtx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	if p.UserAgent != "" {
		req.Header.Set("User-Agent", p.UserAgent)
	}
	res, err := fetch.DoRaw(p.HTTP, req, maxAdvisoryBodyBytes)
	if err != nil {
		return nil, err
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode == http.StatusForbidden || res.StatusCode == http.StatusTooManyRequests {
		return nil, fmt.Errorf("rate limited (status %d)", res.StatusCode)
	}
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status %d", res.StatusCode)
	}
	return io.ReadAll(io.LimitReader(res.Body, maxAdvisoryBodyBytes))
}

func urlQueryEscape(value string) string {
	var builder strings.Builder
	for _, r := range value {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9',
			r == '-', r == '_', r == '.', r == '~':
			builder.WriteRune(r)
		default:
			// Encode the rune's UTF-8 bytes, not the rune value: a
			// multi-byte rune written with %02X would emit more than two
			// hex digits and corrupt the query.
			for _, b := range []byte(string(r)) {
				fmt.Fprintf(&builder, "%%%02X", b)
			}
		}
	}
	return builder.String()
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
