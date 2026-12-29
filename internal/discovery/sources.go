package discovery

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/forria64/sever/internal/fetch"
)

// enumUserAgent identifies the scanner to sources that care.
const enumUserAgent = "sever subdomain enumeration"

// Response body caps for the keyless HTTP reads (hardcoded law): the
// enum JSON pulls and the text scrapes bound what one third-party
// endpoint may stream into the process.
const (
	maxEnumBodyBytes   = 64 << 20
	maxScrapeBodyBytes = 32 << 20
)

// TruncationWarning is a non-fatal cap notice carried alongside a
// successful source result.
type TruncationWarning struct {
	Message string
}

func (e *TruncationWarning) Error() string { return e.Message }

// EnumResult carries one source's output.
type EnumResult struct {
	Source        string
	Hostnames     []string
	IssuanceCount int
	Error         string
	Notes         []string
}

// EnumPull is the merged enum outcome: partial-safe records plus one
// problem line per failed source, so a rate-limited source stops
// hiding behind an empty merge. Stats carries per-source health so the
// run records how many in-scope hosts each source actually contributed.
type EnumPull struct {
	Records  []HostnameRecord
	Problems []string
	Stats    []SourceStat
	Skipped  int
}

// SourceStat is one source's per-run health record: how much it
// contributed to the merged result, and how it failed if it did. The
// count is the in-scope contribution, not the raw payload, so a source
// drowning the merge in out-of-scope noise reads as the empty source
// it effectively is.
type SourceStat struct {
	Source string
	Count  int
	Error  string
}

// HostnameRecord is the merged enum output per hostname.
type HostnameRecord struct {
	Hostname      string
	Sources       []string
	IssuanceCount int
}

// IsCertSource reports whether a source speaks issuance counts.
func IsCertSource(source string) bool {
	switch source {
	case "crt.sh", "certspotter", "crtname", "shodanct":
		return true
	}
	return false
}

// EnumOptions carries the per-source budgets and the dork feature
// settings into RunEnum. Timeout ownership lives here, not at the call
// site: a paginating source needs a budget its own, and a child
// context cannot outlive a caller-applied fan-out deadline.
type EnumOptions struct {
	// EnumTimeoutSeconds bounds each of the legacy keyless sources.
	EnumTimeoutSeconds int
	// Dork configures the search-engine dork sources.
	Dork DorkOptions
}

// DorkOptions carries the search-engine dork feature's runtime
// settings. An empty Dorks list disables both dork sources. Engines
// narrows the registered engines when non-nil: names outside the list
// are skipped, names inside it run.
type DorkOptions struct {
	TimeoutSeconds int
	PaceDDG        float64
	PaceBing       float64
	PaceMojeek     float64
	PaceYandex     float64
	MaxPages       int
	MaxRequests    int
	Engines        []string
	Dorks          []string
}

// sourceEntry is one fan-out source: its identity, its budget, and
// its run.
type sourceEntry struct {
	name    string
	timeout time.Duration
	run     func(ctx context.Context) ([]string, int, error)
}

// RunEnum fans out the keyless sources concurrently, merges their
// hostnames scoped strictly to the target suffix, and deduplicates.
// Per-source failure is isolated into Problems; the merged result is
// partial-safe. Every source runs under its own child timeout from
// opts: EnumTimeoutSeconds for the legacy sources,
// Dork.TimeoutSeconds for the dork sources. The caller's context still bounds everything through
// cancellation.
func RunEnum(
	ctx context.Context, httpClient *http.Client, target string, urlCap int, opts EnumOptions,
) (EnumPull, error) {
	legacyTimeout := time.Duration(opts.EnumTimeoutSeconds) * time.Second
	fetchers := []sourceEntry{
		{"crt.sh", legacyTimeout, func(ctx context.Context) ([]string, int, error) {
			return fetchCrtSh(ctx, httpClient, target)
		}},
		{"certspotter", legacyTimeout, func(ctx context.Context) ([]string, int, error) {
			return fetchCertSpotter(ctx, httpClient, target)
		}},
		{"rapiddns", legacyTimeout, func(ctx context.Context) ([]string, int, error) {
			return fetchRapidDNS(ctx, httpClient, target)
		}},
		{"anubis", legacyTimeout, func(ctx context.Context) ([]string, int, error) {
			return fetchAnubis(ctx, httpClient, target)
		}},
		{"subdomaincenter", legacyTimeout, func(ctx context.Context) ([]string, int, error) {
			return fetchSubdomainCenter(ctx, httpClient, target)
		}},
		{"crtname", legacyTimeout, func(ctx context.Context) ([]string, int, error) {
			return fetchCrtName(ctx, httpClient, target)
		}},
		{"shodanct", legacyTimeout, func(ctx context.Context) ([]string, int, error) {
			return fetchShodanCT(ctx, httpClient, target)
		}},
		{"thc", legacyTimeout, func(ctx context.Context) ([]string, int, error) {
			return fetchTHC(ctx, httpClient, target)
		}},
		{"scanmalware", legacyTimeout, func(ctx context.Context) ([]string, int, error) {
			return fetchScanMalware(ctx, httpClient, target)
		}},
		{"sitedossier", legacyTimeout, func(ctx context.Context) ([]string, int, error) {
			return fetchSiteDossier(ctx, httpClient, target)
		}},
		{"hudsonrock", legacyTimeout, func(ctx context.Context) ([]string, int, error) {
			return fetchHudsonRock(ctx, httpClient, target)
		}},
		{"robtex", legacyTimeout, func(ctx context.Context) ([]string, int, error) {
			return fetchRobtex(ctx, httpClient, target)
		}},
		{"hackertarget", legacyTimeout, func(ctx context.Context) ([]string, int, error) {
			return fetchHackerTarget(ctx, httpClient, target)
		}},
		{"mnemonic", legacyTimeout, func(ctx context.Context) ([]string, int, error) {
			return fetchMnemonic(ctx, httpClient, target)
		}},
	}
	fetchers = append(fetchers, dorkFetchers(httpClient, target, opts.Dork)...)

	results := make([]EnumResult, len(fetchers))
	var wg sync.WaitGroup
	for i, f := range fetchers {
		wg.Add(1)
		go func(i int, f sourceEntry) {
			defer wg.Done()
			hostnames, count, err := runWithTimeout(ctx, f.timeout, f.run)
			result := EnumResult{Source: f.name, Hostnames: hostnames, IssuanceCount: count}
			if err != nil {
				var warning *TruncationWarning
				if errors.As(err, &warning) {
					result.Notes = append(result.Notes, warning.Message)
					if err.Error() != warning.Message {
						result.Error = err.Error()
					}
				} else {
					result.Error = err.Error()
				}
			}
			results[i] = result
		}(i, f)
	}
	wg.Wait()

	records, skipped := mergeEnumResults(results, target, urlCap)
	pull := EnumPull{Records: records, Stats: sourceStats(results, records), Skipped: skipped}
	for _, result := range results {
		if result.Error != "" {
			pull.Problems = append(pull.Problems, fmt.Sprintf("%s: %s", result.Source, result.Error))
		}
		for _, note := range result.Notes {
			pull.Problems = append(pull.Problems, fmt.Sprintf("%s: %s", result.Source, note))
		}
	}
	return pull, nil
}

// runWithTimeout bounds one source's run with its own child context.
// Every source gets its budget from its own start, so a slow source
// never eats another's clock.
func runWithTimeout(
	ctx context.Context, timeout time.Duration,
	run func(ctx context.Context) ([]string, int, error),
) ([]string, int, error) {
	sourceCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	return run(sourceCtx)
}

// sourceStats scores each enum source by its in-scope contribution to
// the merged records.
func sourceStats(results []EnumResult, records []HostnameRecord) []SourceStat {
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

// mergeEnumResults scopes every hostname strictly to the target suffix
// and dedupes sources per hostname.
func mergeEnumResults(results []EnumResult, target string, urlCap int) ([]HostnameRecord, int) {
	target = strings.ToLower(strings.TrimSuffix(target, "."))
	type entry struct {
		record   HostnameRecord
		issuance int
	}
	merged := map[string]*entry{}
	var order []string
	skipped := 0

	add := func(source, hostname string, issuance int) {
		hostname = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(hostname), "."))
		// Every enum source passes through the same shape gate: dork
		// bodies especially yield names with leading or trailing
		// hyphens and underscores that no other source would carry.
		if hostname == "" || !validHostname(hostname) || !withinTargetScope(hostname, target) {
			return
		}
		entryPtr, exists := merged[hostname]
		if !exists {
			if len(merged) >= urlCap {
				skipped++
				return
			}
			entryPtr = &entry{record: HostnameRecord{Hostname: hostname}}
			merged[hostname] = entryPtr
			order = append(order, hostname)
		}
		entryPtr.record.Sources = appendUnique(entryPtr.record.Sources, source)
		if issuance > entryPtr.issuance {
			entryPtr.issuance = issuance
		}
	}

	for _, result := range results {
		for _, hostname := range result.Hostnames {
			issuance := 0
			if IsCertSource(result.Source) {
				issuance = result.IssuanceCount
			}
			add(result.Source, hostname, issuance)
		}
	}

	out := make([]HostnameRecord, 0, len(order))
	for _, hostname := range order {
		entryPtr := merged[hostname]
		if entryPtr == nil {
			continue
		}
		entryPtr.record.IssuanceCount = entryPtr.issuance
		out = append(out, entryPtr.record)
	}
	return out, skipped
}

func appendUnique(values []string, value string) []string {
	for _, existing := range values {
		if existing == value {
			return values
		}
	}
	return append(values, value)
}

// withinTargetScope reports whether hostname is the target or a
// subdomain of it.
func withinTargetScope(hostname, target string) bool {
	return hostname == target || strings.HasSuffix(hostname, "."+target)
}

// fetchJSON GETs and decodes a JSON payload.
func fetchJSON(ctx context.Context, httpClient *http.Client, endpoint string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return fmt.Errorf("building request: %w", err)
	}
	req.Header.Set("User-Agent", enumUserAgent)
	req.Header.Set("Accept", "application/json")

	res, err := fetch.DoRaw(httpClient, req, maxEnumBodyBytes)
	if err != nil {
		return fmt.Errorf("request: %w", err)
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("status %d", res.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, maxEnumBodyBytes))
	if err != nil {
		return fmt.Errorf("body: %w", err)
	}
	if err := json.Unmarshal(body, out); err != nil {
		return fmt.Errorf("decoding: %w", err)
	}
	return nil
}

// hostnamePattern validates candidate hostnames.
var hostnamePattern = regexp.MustCompile(
	`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`)

// htmlCellPattern scrapes candidates out of HTML table cells.
var htmlCellPattern = regexp.MustCompile(
	`>([A-Za-z0-9*_\-]+(?:\.[A-Za-z0-9_\-]+)+)<`)

// siteDossierNextPattern matches the next-page link of the scrape walk.
var siteDossierNextPattern = regexp.MustCompile(`<a href="([A-Za-z0-9/.]+)"><b>`)

func validHostname(candidate string) bool {
	candidate = strings.ToLower(candidate)
	return candidate != "" &&
		!strings.HasPrefix(candidate, "*") &&
		!strings.Contains(candidate, ":") &&
		hostnamePattern.MatchString(candidate)
}

func fetchCrtSh(ctx context.Context, httpClient *http.Client, target string) ([]string, int, error) {
	endpoint := fmt.Sprintf("https://crt.sh/?q=%%.%s&output=json", url.PathEscape(target))
	var entries []struct {
		NameValue string `json:"name_value"`
	}
	if err := fetchJSON(ctx, httpClient, endpoint, &entries); err != nil {
		return nil, 0, err
	}
	var hostnames []string
	for _, entry := range entries {
		for _, name := range strings.Split(entry.NameValue, "\n") {
			name = strings.TrimSpace(name)
			if validHostname(name) {
				hostnames = append(hostnames, name)
			}
		}
	}
	return hostnames, len(entries), nil
}

// fetchOTX is unreferenced: OTX's undocumented /subdomains section
// returns 404 and the keyless url_list section returns 403 (the
// /general section still answers), so the source was dropped from the
// enum fan-out rather than warning on every run. The service may
// re-open keyless indicator access; the code stays, sharing the
// endpoint constant with the dormant archive adapter.
//
//nolint:unused // dormant service adapter, kept for re-enablement

func fetchCertSpotter(ctx context.Context, httpClient *http.Client, target string) ([]string, int, error) {
	endpoint := fmt.Sprintf(
		"https://api.certspotter.com/v1/issuances?domain=%s&include_subdomains=true&expand=dns_names",
		url.QueryEscape(target))
	var entries []struct {
		DNSNames []string `json:"dns_names"`
	}
	if err := fetchJSON(ctx, httpClient, endpoint, &entries); err != nil {
		return nil, 0, err
	}
	var hostnames []string
	for _, entry := range entries {
		hostnames = append(hostnames, entry.DNSNames...)
	}
	return hostnames, len(entries), nil
}

func fetchRapidDNS(ctx context.Context, httpClient *http.Client, target string) ([]string, int, error) {
	endpoint := fmt.Sprintf("https://rapiddns.io/subdomain/%s?full=1", url.PathEscape(target))
	body, err := fetchBody(ctx, httpClient, endpoint)
	if err != nil {
		return nil, 0, err
	}
	marker := `<th scope="col " width="8%">#</th>`
	idx := strings.Index(string(body), marker)
	if idx < 0 {
		// A 200 body without the table marker is a rate-limit or
		// challenge interstitial, never a genuinely empty result: the
		// table renders even for a domain with zero entries.
		return nil, 0, fmt.Errorf("rapiddns: table marker missing (interstitial page?)")
	}
	var hostnames []string
	for _, candidate := range htmlCellPattern.FindAllStringSubmatch(string(body)[idx:], -1) {
		candidate := candidate[1]
		if strings.HasPrefix(candidate, "*") || !validHostname(candidate) {
			continue
		}
		if net.ParseIP(candidate) != nil {
			continue
		}
		hostnames = append(hostnames, candidate)
	}
	return hostnames, 0, nil
}

func fetchAnubis(ctx context.Context, httpClient *http.Client, target string) ([]string, int, error) {
	endpoint := fmt.Sprintf("https://anubisdb.com/anubis/subdomains/%s", url.PathEscape(target))
	var entries []string
	if err := fetchJSON(ctx, httpClient, endpoint, &entries); err != nil {
		return nil, 0, err
	}
	var hostnames []string
	for _, entry := range entries {
		if validHostname(entry) {
			hostnames = append(hostnames, entry)
		}
	}
	return hostnames, 0, nil
}

func fetchSubdomainCenter(ctx context.Context, httpClient *http.Client, target string) ([]string, int, error) {
	endpoint := fmt.Sprintf("https://api.subdomain.center/?domain=%s&engine=cuttlefish", url.QueryEscape(target))
	var entries []string
	if err := fetchJSON(ctx, httpClient, endpoint, &entries); err != nil {
		return nil, 0, err
	}
	var hostnames []string
	for _, entry := range entries {
		if validHostname(entry) {
			hostnames = append(hostnames, entry)
		}
	}
	return hostnames, 0, nil
}

func fetchCrtName(ctx context.Context, httpClient *http.Client, target string) ([]string, int, error) {
	// Apex-only source: the query needs exactly one dot after a www.
	// strip. A genuine subdomain target yields nothing rather than a
	// wrong query against the caller-specified name.
	registrable := strings.TrimPrefix(target, "www.")
	if strings.Count(registrable, ".") != 1 {
		return nil, 0, nil
	}
	endpoint := fmt.Sprintf("https://crt.name/v1/search?apex=%s", url.QueryEscape(registrable))
	body, err := fetchBody(ctx, httpClient, endpoint)
	if err != nil {
		return nil, 0, err
	}
	var hostnames []string
	for _, line := range strings.Split(string(body), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "*.") {
			continue
		}
		if validHostname(line) {
			hostnames = append(hostnames, line)
		}
	}
	return hostnames, 0, nil
}

func fetchShodanCT(ctx context.Context, httpClient *http.Client, target string) ([]string, int, error) {
	endpoint := fmt.Sprintf("https://ctl.shodan.io/api/v1/domain/%s/hostnames", url.PathEscape(target))
	// The endpoint has answered both shapes in the wild: an object
	// {"hostnames":[...]} and a bare JSON array [...]. Decode into
	// json.RawMessage and try the object shape first, the array shape
	// second.
	var raw json.RawMessage
	if err := fetchJSON(ctx, httpClient, endpoint, &raw); err != nil {
		return nil, 0, err
	}
	var entries []string
	var object struct {
		Hostnames []string `json:"hostnames"`
	}
	if objErr := json.Unmarshal(raw, &object); objErr == nil && len(object.Hostnames) > 0 {
		entries = object.Hostnames
	} else if objErr == nil {
		// Empty object: a valid answer carrying no hostnames.
		return nil, 0, nil
	} else if arrErr := json.Unmarshal(raw, &entries); arrErr != nil {
		return nil, 0, fmt.Errorf("shodanct: unexpected response shape: %w", arrErr)
	}
	var hostnames []string
	for _, entry := range entries {
		if validHostname(entry) {
			hostnames = append(hostnames, entry)
		}
	}
	return hostnames, 0, nil
}

// thcPageLimit and thcPageSize are the pagination caps (hardcoded law).
const (
	thcPageLimit = 10
	thcPageSize  = 1000
)

func fetchTHC(ctx context.Context, httpClient *http.Client, target string) ([]string, int, error) {
	endpoint := "https://ip.thc.org/api/v1/lookup/subdomains"
	var hostnames []string
	pageState := ""
	for page := 0; page < thcPageLimit; page++ {
		body, err := json.Marshal(map[string]any{
			"domain":     target,
			"page_state": pageState,
			"limit":      thcPageSize,
		})
		if err != nil {
			return nil, 0, err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(string(body)))
		if err != nil {
			return nil, 0, err
		}
		req.Header.Set("User-Agent", enumUserAgent)
		req.Header.Set("Content-Type", "application/json")
		res, err := fetch.DoRaw(httpClient, req, maxScrapeBodyBytes)
		if err != nil {
			return nil, 0, err
		}
		var payload struct {
			Domains []struct {
				Domain string `json:"domain"`
			} `json:"domains"`
			NextPageState string `json:"next_page_state"`
		}
		readErr := func() error {
			defer func() { _ = res.Body.Close() }()
			if res.StatusCode != http.StatusOK {
				return fmt.Errorf("status %d", res.StatusCode)
			}
			bodyBytes, err := io.ReadAll(io.LimitReader(res.Body, maxScrapeBodyBytes))
			if err != nil {
				return fmt.Errorf("body: %w", err)
			}
			return json.Unmarshal(bodyBytes, &payload)
		}()
		if readErr != nil {
			return nil, 0, fmt.Errorf("thc response: %w", readErr)
		}
		for _, entry := range payload.Domains {
			if validHostname(entry.Domain) {
				hostnames = append(hostnames, entry.Domain)
			}
		}
		pageState = payload.NextPageState
		if pageState == "" || len(payload.Domains) < thcPageSize {
			return hostnames, 0, nil
		}
	}
	return hostnames, 0, &TruncationWarning{
		Message: fmt.Sprintf("thc page cap reached at %d pages", thcPageLimit),
	}
}

func fetchBody(ctx context.Context, httpClient *http.Client, endpoint string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", enumUserAgent)
	res, err := fetch.DoRaw(httpClient, req, maxScrapeBodyBytes)
	if err != nil {
		return nil, err
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status %d", res.StatusCode)
	}
	return io.ReadAll(io.LimitReader(res.Body, maxScrapeBodyBytes))
}

// scanmalwareArchivePageLimit and scanmalwareArchivePageSize are the
// pagination caps (hardcoded law).
const (
	scanmalwareArchivePageLimit = 10
	scanmalwareArchivePageSize  = 100
)

func fetchScanMalware(ctx context.Context, httpClient *http.Client, target string) ([]string, int, error) {
	var hostnames []string
	var errs []error

	var ctPayload struct {
		Subdomains []string `json:"subdomains"`
	}
	if err := fetchJSON(ctx, httpClient,
		fmt.Sprintf("https://scanmalware.com/api/v1/ct/dns/%s?subdomain_limit=5000", url.PathEscape(target)),
		&ctPayload); err != nil {
		errs = append(errs, err)
	} else {
		hostnames = append(hostnames, ctPayload.Subdomains...)
	}

	var hostsPayload struct {
		Subdomains []string `json:"subdomains"`
	}
	if err := fetchJSON(ctx, httpClient,
		fmt.Sprintf("https://scanmalware.com/api/v1/hosts/%s?subdomains_only=true", url.PathEscape(target)),
		&hostsPayload); err != nil {
		errs = append(errs, err)
	} else {
		hostnames = append(hostnames, hostsPayload.Subdomains...)
	}

	for page := 1; page <= scanmalwareArchivePageLimit; page++ {
		var payload struct {
			Results []struct {
				URL      string `json:"url"`
				FinalURL string `json:"final_url"`
			} `json:"results"`
		}
		endpoint := fmt.Sprintf(
			"https://scanmalware.com/api/v1/search/smql?q=domain:*.%s&limit=%d&page=%d",
			url.QueryEscape(target), scanmalwareArchivePageSize, page)
		if err := fetchJSON(ctx, httpClient, endpoint, &payload); err != nil {
			break
		}
		for _, row := range payload.Results {
			for _, value := range []string{row.URL, row.FinalURL} {
				if parsed, err := url.Parse(value); err == nil {
					hostnames = append(hostnames, parsed.Hostname())
				}
			}
		}
		if len(payload.Results) < scanmalwareArchivePageSize {
			break
		}
		if page == scanmalwareArchivePageLimit {
			errs = append(errs, &TruncationWarning{
				Message: fmt.Sprintf("scanmalware page cap reached at %d pages", scanmalwareArchivePageLimit),
			})
		}
	}

	var valid []string
	for _, entry := range hostnames {
		if validHostname(entry) {
			valid = append(valid, entry)
		}
	}
	// Errors surface even when the walk harvested hostnames: a
	// rate-limited sub-endpoint must not hide behind a healthy-looking
	// source (the merge keeps hostnames regardless of Error).
	if len(errs) > 0 {
		return valid, 0, errors.Join(errs...)
	}
	return valid, 0, nil
}

// siteDossierPageLimit caps the scrape walk (hardcoded law).
const siteDossierPageLimit = 5

func fetchSiteDossier(ctx context.Context, httpClient *http.Client, target string) ([]string, int, error) {
	var hostnames []string
	next := fmt.Sprintf("http://www.sitedossier.com/parentdomain/%s", url.PathEscape(target))
	for page := 0; page < siteDossierPageLimit && next != ""; page++ {
		body, err := fetchBody(ctx, httpClient, next)
		if err != nil {
			// Partial results from a mid-walk failure are kept.
			next = ""
			break
		}
		for _, candidate := range htmlCellPattern.FindAllStringSubmatch(string(body), -1) {
			candidate := candidate[1]
			if strings.HasPrefix(candidate, "*") || !validHostname(candidate) {
				continue
			}
			if net.ParseIP(candidate) != nil {
				continue
			}
			hostnames = append(hostnames, candidate)
		}
		nextMatch := siteDossierNextPattern.FindSubmatch(body)
		if nextMatch == nil {
			next = ""
			break
		}
		next = "http://www.sitedossier.com" + string(nextMatch[1])
	}
	if next != "" {
		return hostnames, 0, &TruncationWarning{
			Message: fmt.Sprintf("sitedossier page cap reached at %d pages", siteDossierPageLimit),
		}
	}
	return hostnames, 0, nil
}

func fetchHudsonRock(ctx context.Context, httpClient *http.Client, target string) ([]string, int, error) {
	endpoint := fmt.Sprintf(
		"https://cavalier.hudsonrock.com/api/json/v2/osint-tools/urls-by-domain?domain=%s",
		url.QueryEscape(target))
	var payload struct {
		Data struct {
			EmployeesURLs []struct {
				URL string `json:"url"`
			} `json:"employees_urls"`
			ClientsURLs []struct {
				URL string `json:"url"`
			} `json:"clients_urls"`
		} `json:"data"`
	}
	if err := fetchJSON(ctx, httpClient, endpoint, &payload); err != nil {
		return nil, 0, err
	}
	var hostnames []string
	for _, groups := range [][]struct {
		URL string `json:"url"`
	}{payload.Data.EmployeesURLs, payload.Data.ClientsURLs} {
		for _, entry := range groups {
			if parsed, err := url.Parse(entry.URL); err == nil && validHostname(parsed.Hostname()) {
				hostnames = append(hostnames, parsed.Hostname())
			}
		}
	}
	return hostnames, 0, nil
}

// robtexRecord is one newline-delimited JSON row of the Robtex
// forward passive-DNS response.
type robtexRecord struct {
	RRName string `json:"rrname"`
	RRType string `json:"rrtype"`
}

func fetchRobtex(ctx context.Context, httpClient *http.Client, target string) ([]string, int, error) {
	endpoint := fmt.Sprintf("https://freeapi.robtex.com/pdns/forward/%s", url.PathEscape(target))
	body, err := fetchBody(ctx, httpClient, endpoint)
	if err != nil {
		return nil, 0, err
	}
	var count int
	var hostnames []string
	for line := range strings.SplitSeq(string(body), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var record robtexRecord
		if err := json.Unmarshal([]byte(line), &record); err != nil {
			continue
		}
		count++
		if record.RRType != "A" && record.RRType != "AAAA" && record.RRType != "CNAME" {
			continue
		}
		if validHostname(record.RRName) {
			hostnames = append(hostnames, record.RRName)
		}
	}
	return hostnames, count, nil
}

func fetchHackerTarget(ctx context.Context, httpClient *http.Client, target string) ([]string, int, error) {
	endpoint := fmt.Sprintf(
		"https://api.hackertarget.com/hostsearch/?q=%s", url.QueryEscape(target))
	body, err := fetchBody(ctx, httpClient, endpoint)
	if err != nil {
		return nil, 0, err
	}
	var hostnames []string
	for line := range strings.SplitSeq(string(body), "\n") {
		hostname, _, found := strings.Cut(line, ",")
		hostname = strings.TrimSpace(hostname)
		if found && validHostname(hostname) {
			hostnames = append(hostnames, hostname)
		}
	}
	return hostnames, 0, nil
}

// mnemonicPageLimit and mnemonicPageSize are the pagination caps
// (hardcoded law): the keyless tier serves 25 rows per call.
const (
	mnemonicPageLimit = 10
	mnemonicPageSize  = 25
)

func fetchMnemonic(ctx context.Context, httpClient *http.Client, target string) ([]string, int, error) {
	var hostnames []string
	var count int
	more := false
	for offset := 0; offset < mnemonicPageLimit*mnemonicPageSize; offset += mnemonicPageSize {
		endpoint := fmt.Sprintf(
			"https://api.mnemonic.no/pdns/v3/%s?size=%d&offset=%d",
			url.PathEscape(target), mnemonicPageSize, offset)
		var payload struct {
			ResponseCode int `json:"responseCode"`
			Data         []struct {
				Query  string `json:"query"`
				RRType string `json:"rrtype"`
			} `json:"data"`
		}
		if err := fetchJSON(ctx, httpClient, endpoint, &payload); err != nil {
			// Partial results from a mid-walk failure are kept.
			more = false
			break
		}
		if payload.ResponseCode != http.StatusOK {
			// Keep the pages already harvested (the urlscan pattern)
			// but surface the failure: a non-200 response code is a
			// source problem, never a clean stop.
			return hostnames, count, fmt.Errorf("mnemonic response: status %d", payload.ResponseCode)
		}
		for _, entry := range payload.Data {
			count++
			if entry.RRType != "A" && entry.RRType != "AAAA" && entry.RRType != "CNAME" {
				continue
			}
			if validHostname(entry.Query) {
				hostnames = append(hostnames, entry.Query)
			}
		}
		if len(payload.Data) < mnemonicPageSize {
			more = false
			break
		}
		more = true
	}
	if more {
		return hostnames, count, &TruncationWarning{
			Message: fmt.Sprintf("mnemonic page cap reached at %d pages", mnemonicPageLimit),
		}
	}
	return hostnames, count, nil
}
