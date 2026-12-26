package cve

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/forria64/sever/internal/fetch"
)

// osvBatch queries OSV.dev with the package names it is given; the
// current pipeline calls it once per package product.
func (p *Passer) osvBatch(ctx context.Context, packages []string, versions []string) (map[string][]advisory, error) {
	base := p.OSVBase
	if base == "" {
		base = "https://api.osv.dev/v1/querybatch"
	}
	queries := make([]map[string]any, 0, len(packages))
	for index, pkg := range packages {
		query := map[string]any{
			"package": map[string]any{"name": pkg, "ecosystem": "npm"},
		}
		if index < len(versions) && versions[index] != "" {
			// OSV filters versioned queries to advisories whose
			// affected ranges cover the version.
			query["version"] = versions[index]
		}
		queries = append(queries, query)
	}
	payload, err := json.Marshal(map[string]any{"queries": queries})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base, strings.NewReader(string(payload)))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if p.UserAgent != "" {
		req.Header.Set("User-Agent", p.UserAgent)
	}
	res, err := fetch.DoRaw(p.HTTP, req, maxAdvisoryBodyBytes)
	if err != nil {
		return nil, err
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("osv status %d", res.StatusCode)
	}
	var parsed struct {
		Results []struct {
			VulnIDs []string `json:"vulns"`
		} `json:"results"`
	}
	decodeCtx := json.NewDecoder(io.LimitReader(res.Body, maxAdvisoryBodyBytes))
	if err := decodeCtx.Decode(&parsed); err != nil {
		return nil, err
	}

	matches := make(map[string][]advisory, len(packages))
	count := min(len(parsed.Results), len(packages))
	for i := 0; i < count; i++ {
		result := parsed.Results[i]
		pkg := packages[i]
		var records []advisory
		for _, vulnID := range result.VulnIDs {
			records = append(records, advisory{
				ID:                  vulnID,
				Sources:             []string{"osv"},
				allVersionsAffected: true,
			})
		}
		matches[pkg] = records
	}
	return matches, nil
}

// enrich adds KEV membership, EPSS scores, and npms.io scores to the
// findings.
func (p *Passer) enrich(ctx context.Context, findings []Finding, product ProductInput) {
	p.enrichKEV(ctx, findings)
	p.enrichEPSS(ctx, findings)
	if product.Source == "bundle_dep" {
		p.enrichNpms(ctx, findings, product.Product)
	}
}

func (p *Passer) enrichKEV(ctx context.Context, findings []Finding) {
	kev, ok := p.kevCatalog(ctx)
	if !ok {
		return
	}
	for i := range findings {
		findings[i].KEV = kev[findings[i].ID]
	}
}

// kevCatalog downloads and memoizes the KEV membership set after a
// successful load. Failed attempts retry after a short cooldown so a
// transient upstream error does not disable KEV for the process.
func (p *Passer) kevCatalog(ctx context.Context) (map[string]bool, bool) {
	const kevRetryInterval = time.Minute
	p.kevMu.Lock()
	defer p.kevMu.Unlock()
	if p.kevLoaded {
		return p.kevSet, true
	}
	if !p.kevLastTried.IsZero() && time.Since(p.kevLastTried) < kevRetryInterval {
		return nil, false
	}
	p.kevLastTried = time.Now()
	base := p.KEVBase
	if base == "" {
		base = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	}
	body, err := p.getJSON(context.WithoutCancel(ctx), base, circlHTTPTimeout)
	if err != nil {
		if p.Logger != nil {
			p.Logger.Warn("kev catalog unavailable", "error", err)
		}
		return nil, false
	}
	var feed struct {
		Vulnerabilities []struct {
			CVEID string `json:"cveID"`
		} `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(body, &feed); err != nil {
		if p.Logger != nil {
			p.Logger.Warn("kev catalog decode failed", "error", err)
		}
		return nil, false
	}
	kev := make(map[string]bool, len(feed.Vulnerabilities))
	for _, entry := range feed.Vulnerabilities {
		kev[entry.CVEID] = true
	}
	p.kevSet = kev
	p.kevLoaded = true
	return p.kevSet, true
}

func (p *Passer) enrichEPSS(ctx context.Context, findings []Finding) {
	base := p.EPSSBase
	if base == "" {
		base = "https://api.first.org/data/v1/epss"
	}
	for _, batch := range batchByID(findings, p.epssBatch()) {
		if p.EPSSPace > 0 {
			if err := sleepCtx(ctx, p.EPSSPace); err != nil {
				return
			}
		}
		escaped := make([]string, len(batch))
		for i, id := range batch {
			escaped[i] = urlQueryEscape(id)
		}
		endpoint := base + "?cve=" + strings.Join(escaped, ",")
		body, err := p.getJSON(ctx, endpoint, defaultHTTPTimeout)
		if err != nil {
			continue
		}
		var parsed struct {
			Data []struct {
				CVE  string `json:"cve"`
				EPSS string `json:"epss"`
			} `json:"data"`
		}
		if json.Unmarshal(body, &parsed) != nil {
			continue
		}
		scores := make(map[string]float64, len(parsed.Data))
		for _, entry := range parsed.Data {
			score, _ := strconv.ParseFloat(entry.EPSS, 64)
			scores[entry.CVE] = score
		}
		for i := range findings {
			if score, ok := scores[findings[i].ID]; ok {
				findings[i].EPSS = score
			}
		}
	}
}

func (p *Passer) enrichNpms(ctx context.Context, findings []Finding, pkg string) {
	base := p.NpmsBase
	if base == "" {
		base = "https://api.npms.io/v2/package"
	}
	endpoint := fmt.Sprintf("%s/%s", base, urlQueryEscape(pkg))
	body, err := p.getJSON(ctx, endpoint, defaultHTTPTimeout)
	if err != nil {
		return
	}
	var parsed struct {
		Score struct {
			Final float64 `json:"final"`
		} `json:"score"`
	}
	if json.Unmarshal(body, &parsed) != nil {
		return
	}
	for i := range findings {
		findings[i].NPMSScore = parsed.Score.Final
	}
}

// epssBatch returns the configured batch size, floored at 1.
func (p *Passer) epssBatch() int {
	if p.EPSSBatchSize > 0 {
		return p.EPSSBatchSize
	}
	return 1
}

func batchByID(findings []Finding, size int) [][]string {
	ids := make([]string, 0, len(findings))
	for _, finding := range findings {
		ids = append(ids, finding.ID)
	}
	var batches [][]string
	for len(ids) > 0 {
		chunk := ids
		if len(chunk) > size {
			chunk = chunk[:size]
		}
		batches = append(batches, chunk)
		ids = ids[len(chunk):]
	}
	return batches
}

// SortFindings orders KEV-first, then EPSS, then CVSS (the store's read
// side mirrors this, but the pass output is sorted before returning).
func SortFindings(findings []Finding) {
	sort.SliceStable(findings, func(i, j int) bool {
		if findings[i].KEV != findings[j].KEV {
			return findings[i].KEV
		}
		if findings[i].EPSS != findings[j].EPSS {
			return findings[i].EPSS > findings[j].EPSS
		}
		return findings[i].CVSS > findings[j].CVSS
	})
}

// MemoStore is the per-target memo cache interface (the store's
// cve_memo table satisfies it).
type MemoStore interface {
	Get(ctx context.Context, product, queryKey string) (string, error)
	Put(ctx context.Context, product, queryKey, resultJSON string, fetchedAt time.Time) error
}
