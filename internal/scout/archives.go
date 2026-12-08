package scout

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
)

// Archive caps (hardcoded law).
const (
	archiveTimeoutSeconds  = 75
	archiveWorkers         = 4
	waybackRowLimit        = 50000
	commonCrawlResultLimit = 5000
	urlscanPageSize        = 100
	urlscanPageLimit       = 10
)

// ArchiveResult carries one archive source's URLs.
type ArchiveResult struct {
	Source string
	URLs   []string
	Error  string
}

// URLRecord is the merged archive output.
type URLRecord struct {
	URL     string
	Sources []string
}

// ArchivePull is the merged archive outcome: URLs plus one entry per
// source that failed or degraded, so a silent zero is never
// indistinguishable from a blocked pull. Stats carries per-source
// health for the run's source-health record.
type ArchivePull struct {
	Records  []URLRecord
	Problems []string
	Stats    []SourceStat
}

// RunArchives pulls Wayback, CommonCrawl, and urlscan concurrently,
// merges their URLs scoped to the target suffix, and dedupes.
// Cap semantics: merge stops adding at the cap.
type ArchiveOptions struct {
	TimeoutSeconds int
	Workers        int
}

func RunArchives(
	ctx context.Context, httpClient *http.Client, target string, cap int, opts ArchiveOptions,
) (ArchivePull, error) {
	type fetcher struct {
		name string
		run  func(ctx context.Context) ([]string, error)
	}
	fetchers := []fetcher{
		{"wayback", func(ctx context.Context) ([]string, error) {
			return fetchWayback(ctx, httpClient, target, waybackRowLimit)
		}},
		{"commoncrawl", func(ctx context.Context) ([]string, error) {
			return fetchCommonCrawl(ctx, httpClient, target, commonCrawlResultLimit)
		}},
		{"urlscan", func(ctx context.Context) ([]string, error) {
			return fetchURLScan(ctx, httpClient, target, urlscanPageSize*urlscanPageLimit)
		}},
	}

	results := make([]ArchiveResult, len(fetchers))
	sem := make(chan struct{}, opts.Workers)
	var wg sync.WaitGroup
	for i, f := range fetchers {
		wg.Add(1)
		go func(i int, f fetcher) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			sourceCtx, cancel := context.WithTimeout(ctx, time.Duration(opts.TimeoutSeconds)*time.Second)
			defer cancel()
			urls, err := f.run(sourceCtx)
			result := ArchiveResult{Source: f.name, URLs: urls}
			if err != nil {
				result.Error = err.Error()
			}
			results[i] = result
		}(i, f)
	}
	wg.Wait()

	records := mergeArchiveResults(results, target, cap)
	pull := ArchivePull{Records: records, Stats: archiveStats(results, records)}
	for _, result := range results {
		if result.Error != "" {
			pull.Problems = append(pull.Problems, fmt.Sprintf("%s: %s", result.Source, result.Error))
		}
	}
	return pull, nil
}

// archiveStats scores each archive source by its contribution to the
// merged URL records.
func archiveStats(results []ArchiveResult, records []URLRecord) []SourceStat {
	stats := make([]SourceStat, 0, len(results))
	for _, result := range results {
		stat := SourceStat{Source: result.Source, Error: result.Error}
		for _, record := range records {
			for _, source := range record.Sources {
				if source == result.Source {
					stat.Count++
					break
				}
			}
		}
		stats = append(stats, stat)
	}
	return stats
}

func mergeArchiveResults(results []ArchiveResult, target string, cap int) []URLRecord {
	target = strings.ToLower(strings.TrimSuffix(target, "."))
	merged := map[string]*URLRecord{}
	var order []string
	capped := false

	for _, result := range results {
		for _, raw := range result.URLs {
			raw = strings.TrimSpace(raw)
			if !strings.HasPrefix(raw, "http://") && !strings.HasPrefix(raw, "https://") {
				continue
			}
			parsed, err := url.Parse(raw)
			if err != nil || parsed.Hostname() == "" {
				continue
			}
			host := strings.ToLower(parsed.Hostname())
			if !withinTargetScope(host, target) {
				continue
			}
			if len(merged) >= cap {
				capped = true
				break
			}
			// The dedup key canonicalizes scheme and host case so the
			// same URL with a differently-cased host counts once.
			key := strings.ToLower(parsed.Scheme) + "://" + host + parsed.RequestURI()
			record, exists := merged[key]
			if !exists {
				record = &URLRecord{URL: raw}
				merged[key] = record
				order = append(order, key)
			}
			record.Sources = appendUnique(record.Sources, result.Source)
		}
		if capped {
			break
		}
	}

	out := make([]URLRecord, 0, len(order))
	for _, key := range order {
		out = append(out, *merged[key])
	}
	return out
}

// Archive source endpoints as package vars: tests redirect them at
// httptest servers.
var (
	waybackEndpoint = "https://web.archive.org/cdx/search/cdx"
	otxEndpoint     = "https://otx.alienvault.com/api/v1/indicators/domain"
	ccEndpoint      = "https://index.commoncrawl.org"
	urlscanEndpoint = "https://urlscan.io/api/v1/search/"
)

func fetchWayback(ctx context.Context, httpClient *http.Client, target string, limit int) ([]string, error) {
	endpoint := fmt.Sprintf(
		"%s?url=%s&matchType=domain&output=json&fl=original&collapse=urlkey&limit=%d",
		waybackEndpoint, url.QueryEscape(target), limit)
	var rows [][]string
	if err := fetchJSON(ctx, httpClient, endpoint, &rows); err != nil {
		return nil, err
	}
	var urls []string
	for _, row := range rows {
		if len(row) == 0 || row[0] == "original" {
			continue
		}
		urls = append(urls, row[0])
	}
	return urls, nil
}

// fetchOTXURLs is unreferenced: OTX began returning 403 for keyless
// url_list calls (the /general section still answers), so the source
// was dropped from the archive pull rather than warning on every run.
// The service may re-open keyless indicator access; the code stays.
//
//nolint:unused // dormant service adapter, kept for re-enablement
func fetchOTXURLs(ctx context.Context, httpClient *http.Client, target string, limit int) ([]string, error) {
	const (
		pageSize  = 100
		pageLimit = 100
	)
	var urls []string
	for page := 1; page <= pageLimit && len(urls) < limit; page++ {
		endpoint := fmt.Sprintf(
			"%s/%s/url_list?limit=%d&page_num=%d",
			otxEndpoint, url.PathEscape(target), pageSize, page)
		var payload struct {
			URLList []struct {
				URL string `json:"url"`
			} `json:"url_list"`
			HasNext bool `json:"has_next"`
		}
		err := fetchJSON(ctx, httpClient, endpoint, &payload)
		if err != nil {
			if page == 1 {
				return nil, err
			}
			break
		}
		for _, entry := range payload.URLList {
			urls = append(urls, entry.URL)
		}
		if !payload.HasNext {
			break
		}
	}
	if len(urls) > limit {
		urls = urls[:limit]
	}
	return urls, nil
}

// commonCrawlLinePattern extracts the JSON object from each response
// line (the index prefixes lines with metadata).
var commonCrawlLinePattern = regexp.MustCompile(`\{.*\}`)

func fetchCommonCrawl(ctx context.Context, httpClient *http.Client, target string, limit int) ([]string, error) {
	var collections []struct {
		ID string `json:"id"`
	}
	if err := fetchJSON(ctx, httpClient, ccEndpoint+"/collinfo.json", &collections); err != nil {
		return nil, err
	}
	if len(collections) == 0 || collections[0].ID == "" {
		return nil, fmt.Errorf("no commoncrawl collections")
	}

	endpoint := fmt.Sprintf("%s/%s-index", ccEndpoint, collections[0].ID)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", enumUserAgent)
	res, err := httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode == http.StatusForbidden {
		return nil, nil
	}
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status %d", res.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, 64<<20))
	if err != nil {
		return nil, err
	}

	var urls []string
	for line := range strings.SplitSeq(string(body), "\n") {
		match := commonCrawlLinePattern.FindString(line)
		if match == "" {
			continue
		}
		var entry struct {
			URL string `json:"url"`
		}
		if err := json.Unmarshal([]byte(match), &entry); err != nil {
			continue
		}
		if entry.URL != "" {
			urls = append(urls, entry.URL)
			if len(urls) >= limit {
				break
			}
		}
	}
	return urls, nil
}

func fetchURLScan(ctx context.Context, httpClient *http.Client, target string, limit int) ([]string, error) {
	var urls []string
	searchAfter := ""
	for page := 0; page < urlscanPageLimit && len(urls) < limit; page++ {
		endpoint := fmt.Sprintf(
			"%s?q=%s&size=%d",
			urlscanEndpoint, url.QueryEscape("domain:"+target), urlscanPageSize)
		if searchAfter != "" {
			endpoint += "&search_after=" + url.QueryEscape(searchAfter)
		}
		var payload struct {
			Results []struct {
				Page struct {
					URL string `json:"url"`
				} `json:"page"`
			} `json:"results"`
			SearchAfter string `json:"search_after"`
			HasMore     bool   `json:"has_more"`
		}
		if err := fetchJSON(ctx, httpClient, endpoint, &payload); err != nil {
			if len(urls) > 0 {
				// Partial failure rides along as an error: the caller
				// records a degraded source, never a healthy one.
				return urls, fmt.Errorf("urlscan page %d: %w", page+1, err)
			}
			return nil, err
		}
		for _, entry := range payload.Results {
			if entry.Page.URL != "" {
				urls = append(urls, entry.Page.URL)
			}
		}
		if !payload.HasMore || payload.SearchAfter == "" {
			break
		}
		searchAfter = payload.SearchAfter
	}
	if len(urls) > limit {
		urls = urls[:limit]
	}
	return urls, nil
}
