package cve

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type fakeMemo struct {
	entries map[string]string
	puts    int
}

func (f *fakeMemo) Get(_ context.Context, product, queryKey string) (string, error) {
	value, ok := f.entries[product+"|"+queryKey]
	if !ok {
		return "", errMemoMiss
	}
	return value, nil
}

func (f *fakeMemo) Put(_ context.Context, product, queryKey, resultJSON string, _ time.Time) error {
	f.entries[product+"|"+queryKey] = resultJSON
	f.puts++
	return nil
}

var errMemoMiss = errors.New("miss")

func TestKeywordPhrase(t *testing.T) {
	cases := map[string]string{
		"apache_httpd":  "apache httpd",
		"apache-tomcat": "apache tomcat",
		"asp.net":       "asp.net",
		"d3.js":         "d3.js",
		"lighttpd":      "lighttpd",
		"underscore-js": "underscore js",
		"a_-b":          "a b",
	}
	for product, want := range cases {
		if got := keywordPhrase(product); got != want {
			t.Fatalf("keywordPhrase(%q) = %q, want %q", product, got, want)
		}
	}
}

// TestKeywordPhraseDrivesQueryURLs pins the normalization at the query
// boundary: a dead underscore token goes out as a space-joined phrase,
// and the stored token and memo key keep their raw shape.
func TestKeywordPhraseDrivesQueryURLs(t *testing.T) {
	var got string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.URL.Query().Get("keywordSearch")
		_ = json.NewEncoder(w).Encode(map[string]any{"vulnerabilities": []any{}})
	}))
	defer server.Close()

	passer := &Passer{HTTP: server.Client(), NVDBase: server.URL}
	_, err := passer.nvdSearch(context.Background(), "apache_httpd")
	if err != nil {
		t.Fatalf("nvdSearch: %v", err)
	}
	if got != "apache httpd" {
		t.Fatalf("keyword query %q, want %q", got, "apache httpd")
	}
}

// TestUserAgentRidesEveryRequest pins the identity UA contract: the
// configured UserAgent rides advisory GETs and the OSV batch POST.
func TestUserAgentRidesEveryRequest(t *testing.T) {
	var gotNVD, gotOSV string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			gotOSV = r.UserAgent()
			_ = json.NewEncoder(w).Encode(map[string]any{"results": []any{}})
			return
		}
		gotNVD = r.UserAgent()
		_ = json.NewEncoder(w).Encode(map[string]any{"vulnerabilities": []any{}})
	}))
	defer server.Close()

	passer := &Passer{HTTP: server.Client(), NVDBase: server.URL, OSVBase: server.URL,
		UserAgent: "sever/2.0.0-test"}
	if _, err := passer.nvdSearch(context.Background(), "example product"); err != nil {
		t.Fatalf("nvdSearch: %v", err)
	}
	if _, err := passer.osvBatch(context.Background(), []string{"example-pkg"}, []string{""}); err != nil {
		t.Fatalf("osvBatch: %v", err)
	}
	if gotNVD != "sever/2.0.0-test" {
		t.Fatalf("NVD request UA = %q, want configured identity", gotNVD)
	}
	if gotOSV != "sever/2.0.0-test" {
		t.Fatalf("OSV batch UA = %q, want configured identity", gotOSV)
	}
}

func TestConservatismRule(t *testing.T) {
	// NVD returns one advisory naming a different product; the queried
	// product is unpinned, and no criterion marks it all-version
	// affected, so it must be suppressed.
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"vulnerabilities": []map[string]any{
				{"cve": map[string]any{
					"id":        "CVE-2024-0001",
					"published": "2024-01-01",
					"descriptions": []map[string]any{
						{"lang": "en", "value": "bad"},
					},
					"metrics": map[string]any{},
				}},
			},
		})
	}))
	defer server.Close()

	passer := &Passer{HTTP: server.Client(), NVDBase: server.URL}
	findings, err := passer.Run(context.Background(), []ProductInput{
		{Product: "example", Version: "", Source: "tech"},
	}, nil, 50, 50)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(findings) != 0 {
		t.Fatalf("unpinned product must suppress version-specific advisories: %+v", findings)
	}
}

func TestPinnedProductReportsAdvisories(t *testing.T) {
	// The record carries no configurations field, so the range gate
	// must fail soft and report.
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"vulnerabilities": []map[string]any{
				{"cve": map[string]any{
					"id":        "CVE-2024-0002",
					"published": "2024-01-01",
					"descriptions": []map[string]any{
						{"lang": "en", "value": "bad"},
					},
					"metrics": map[string]any{
						"cvssMetricV31": []map[string]any{
							{"cvssData": map[string]any{"baseScore": 9.8}},
						},
					},
				}},
			},
		})
	}))
	defer server.Close()

	passer := &Passer{HTTP: server.Client(), NVDBase: server.URL}
	findings, err := passer.Run(context.Background(), []ProductInput{
		{Product: "example", Version: "1.2.3", Source: "bundle_dep"},
	}, nil, 50, 50)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(findings) != 1 || findings[0].ID != "CVE-2024-0002" {
		t.Fatalf("pinned product must report: %+v", findings)
	}
	if findings[0].CVSS != 9.8 {
		t.Fatalf("cvss lost: %+v", findings[0])
	}
	if !contains(findings[0].Sources, "nvd") {
		t.Fatalf("source lost: %+v", findings[0].Sources)
	}
	if findings[0].Description != "bad" {
		t.Fatalf("description lost: %+v", findings[0])
	}
}

func TestRunReportFlagsResultCapTruncation(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"vulnerabilities": []map[string]any{
				{"cve": map[string]any{
					"id":        "CVE-2024-0004",
					"published": "2024-01-01",
					"descriptions": []map[string]any{
						{"lang": "en", "value": "bad"},
					},
					"metrics": map[string]any{},
				}},
			},
		})
	}))
	defer server.Close()

	passer := &Passer{HTTP: server.Client(), NVDBase: server.URL}
	findings, report, err := passer.RunReport(context.Background(), []ProductInput{
		{Product: "example", Version: "1.2.3", Source: "bundle_dep"},
		{Product: "other", Version: "4.5.6", Source: "bundle_dep"},
	}, nil, 50, 1)
	if err != nil {
		t.Fatalf("RunReport: %v", err)
	}
	if len(findings) != 1 || report.ProductsEvaluated != 1 || !report.ResultsTruncated {
		t.Fatalf("report = %+v findings = %+v, want one finding and truncation", report, findings)
	}
}

func TestMemoHitSkipsNVD(t *testing.T) {
	nvdHits := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		nvdHits++
		_, _ = w.Write([]byte(`{"vulnerabilities":[]}`))
	}))
	defer server.Close()

	memo := &fakeMemo{entries: map[string]string{}}
	encoded, _ := json.Marshal([]Finding{{ID: "CVE-2024-0003", MatchedPackages: []string{"example"}}})
	_ = memo.Put(context.Background(), "example", "v=1.0.0", string(encoded), time.Now())

	passer := &Passer{HTTP: server.Client(), NVDBase: server.URL}
	findings, err := passer.Run(context.Background(), []ProductInput{
		{Product: "example", Version: "1.0.0", Source: "tech"},
	}, memo, 50, 50)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(findings) != 1 || findings[0].ID != "CVE-2024-0003" {
		t.Fatalf("memo hit wrong: %+v", findings)
	}
	if nvdHits != 0 {
		t.Fatalf("memo hit must skip NVD: %d hits", nvdHits)
	}
}

// The memo stores empty result sets too: a zero-finding product must
// not refetch NVD on every run.
func TestMemoPutOnEmptyResults(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"vulnerabilities": []map[string]any{},
		})
	}))
	defer server.Close()

	memo := &fakeMemo{entries: map[string]string{}}
	passer := &Passer{HTTP: server.Client(), NVDBase: server.URL}
	_, err := passer.Run(context.Background(), []ProductInput{
		{Product: "example", Version: "2.0.0", Source: "tech"},
	}, memo, 50, 50)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if memo.puts != 1 {
		t.Fatalf("empty result set must be memoized: %d puts", memo.puts)
	}
}

func TestMemoPutOnFreshResults(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"vulnerabilities": []map[string]any{
				{"cve": map[string]any{
					"id": "CVE-2024-0004",
					"descriptions": []map[string]any{
						{"lang": "en", "value": "x"},
					},
				}},
			},
		})
	}))
	defer server.Close()

	memo := &fakeMemo{entries: map[string]string{}}
	passer := &Passer{HTTP: server.Client(), NVDBase: server.URL}
	findings, err := passer.Run(context.Background(), []ProductInput{
		{Product: "example", Version: "2.0.0", Source: "tech"},
	}, memo, 50, 50)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("findings wrong: %+v", findings)
	}
	if memo.puts != 1 {
		t.Fatalf("memo not written: %d puts", memo.puts)
	}
}

func TestSortFindingsKEVFirst(t *testing.T) {
	findings := []Finding{
		{ID: "CVE-1", CVSS: 5.0},
		{ID: "CVE-2", CVSS: 3.0, KEV: true},
		{ID: "CVE-3", CVSS: 9.0, EPSS: 0.9},
		{ID: "CVE-4", CVSS: 9.0, EPSS: 0.95},
	}
	SortFindings(findings)
	if findings[0].ID != "CVE-2" {
		t.Fatalf("kev must sort first: %+v", findings)
	}
	if findings[1].ID != "CVE-4" || findings[2].ID != "CVE-3" {
		t.Fatalf("epss order wrong: %+v", findings)
	}
}

func TestProductSortPinnedFirst(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"vulnerabilities":[]}`))
	}))
	defer server.Close()

	passer := &Passer{HTTP: server.Client(), NVDBase: server.URL}
	// Reach into the sort through the probe callback: pinned products
	// must occupy the first two slots when the cap truncates.
	var evaluated []string
	_, err := passer.Run(context.Background(),
		[]ProductInput{
			{Product: "alpha", Version: "", Source: "tech_version"},
			{Product: "beta", Version: "1.0.0", Source: "tech_version"},
			{Product: "gamma", Version: "", Source: "tech_version"},
			{Product: "delta", Version: "2.0.0", Source: "tech_version"},
		}, nil, 2, 50,
		func(product string, index, total int) {
			evaluated = append(evaluated, product)
		})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(evaluated) != 2 || evaluated[0] != "beta" || evaluated[1] != "delta" {
		t.Fatalf("cap must keep pinned products: %v", evaluated)
	}
}

func TestProductSortAlphabeticalInsideTier(t *testing.T) {
	inputs := []ProductInput{
		{Product: "zeta", Version: "1.0.0", Source: "tech_version"},
		{Product: "alpha", Version: "1.0.0", Source: "tech_version"},
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"vulnerabilities":[]}`))
	}))
	defer server.Close()

	passer := &Passer{HTTP: server.Client(), NVDBase: server.URL}
	var evaluated []string
	_, err := passer.Run(context.Background(), inputs, nil, 10, 50,
		func(product string, index, total int) {
			evaluated = append(evaluated, product)
		})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(evaluated) != 2 || evaluated[0] != "alpha" || evaluated[1] != "zeta" {
		t.Fatalf("alphabetical inside the pinned tier: %v", evaluated)
	}
}

func TestCIRCLFallback(t *testing.T) {
	nvd := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	}))
	defer nvd.Close()
	circl := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`[{"id":"CVE-2024-0005","Published":"2024-02-02","summary":"s","cvss":7.5}]`))
	}))
	defer circl.Close()

	passer := &Passer{HTTP: circl.Client(), NVDBase: nvd.URL, CIRCLBase: circl.URL}
	findings, err := passer.Run(context.Background(), []ProductInput{
		{Product: "example", Version: "3.0.0", Source: "tech"},
	}, nil, 50, 50)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(findings) != 1 || findings[0].ID != "CVE-2024-0005" {
		t.Fatalf("circl fallback wrong: %+v", findings)
	}
	if !contains(findings[0].Sources, "circl") {
		t.Fatalf("circl source lost: %+v", findings[0].Sources)
	}
}

// cveWithConfig is one NVD record with a single configuration node.
func cveWithConfig(id, criteria, endExcluding string, vulnerable bool) map[string]any {
	record := map[string]any{
		"id":           id,
		"published":    "2024-01-01",
		"descriptions": []map[string]any{{"lang": "en", "value": "d"}},
		"configurations": []map[string]any{
			{"nodes": []map[string]any{
				{"operator": "OR", "negate": false, "cpeMatch": []map[string]any{
					{
						"vulnerable":          vulnerable,
						"criteria":            criteria,
						"versionEndExcluding": endExcluding,
					},
				}},
			}},
		},
	}
	return map[string]any{"vulnerabilities": []map[string]any{{"cve": record}}}
}

// TestPinnedVersionOutsideRangeDropsAdvisory pins the false-positive
// class this gate exists for: contact-form-7 6.1.3 against the
// before-5.3.2 range must not report.
func TestPinnedVersionOutsideRangeDropsAdvisory(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(cveWithConfig(
			"CVE-2020-35489",
			"cpe:2.3:a:rocklobster:contact_form_7:*:*:*:*:*:wordpress:*:*",
			"5.3.2", true,
		))
	}))
	defer server.Close()

	passer := &Passer{HTTP: server.Client(), NVDBase: server.URL}
	findings, err := passer.Run(context.Background(), []ProductInput{
		{Product: "contact-form-7", Version: "6.1.3", Source: "tech_version"},
	}, nil, 50, 50)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(findings) != 0 {
		t.Fatalf("version outside the affected range must not report: %+v", findings)
	}
}

func TestPinnedVersionInsideRangeReports(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(cveWithConfig(
			"CVE-2024-0006",
			"cpe:2.3:a:examplevendor:example:*:*:*:*:*:*:*:*",
			"2.0.0", true,
		))
	}))
	defer server.Close()

	passer := &Passer{HTTP: server.Client(), NVDBase: server.URL}
	findings, err := passer.Run(context.Background(), []ProductInput{
		{Product: "example", Version: "1.9.0", Source: "tech_version"},
	}, nil, 50, 50)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(findings) != 1 || findings[0].ID != "CVE-2024-0006" {
		t.Fatalf("version inside the affected range must report: %+v", findings)
	}
}

// TestPinnedDropsAdvisoryNamingOtherProduct pins the noise class where
// the keyword phrase matches a description that only mentions the
// product: the configuration must name the queried product.
func TestPinnedDropsAdvisoryNamingOtherProduct(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(cveWithConfig(
			"CVE-2024-0007",
			"cpe:2.3:a:other:other_product:*:*:*:*:*:*:*:*",
			"2.0.0", true,
		))
	}))
	defer server.Close()

	passer := &Passer{HTTP: server.Client(), NVDBase: server.URL}
	findings, err := passer.Run(context.Background(), []ProductInput{
		{Product: "example", Version: "1.0.0", Source: "tech_version"},
	}, nil, 50, 50)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(findings) != 0 {
		t.Fatalf("advisory naming another product must not report: %+v", findings)
	}
}

// TestUnpinnedReportsUnboundedCriterion pins the all-version case: an
// unbounded positive criterion for the product is the record saying
// every version is affected, which is exactly what the conservatism
// rule lets unpinned products report.
func TestUnpinnedReportsUnboundedCriterion(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"vulnerabilities": []map[string]any{{"cve": map[string]any{
				"id":           "CVE-2024-0008",
				"published":    "2024-01-01",
				"descriptions": []map[string]any{{"lang": "en", "value": "d"}},
				"configurations": []map[string]any{
					{"nodes": []map[string]any{
						{"operator": "OR", "negate": false, "cpeMatch": []map[string]any{
							{"vulnerable": true, "criteria": "cpe:2.3:a:examplevendor:example:*:*:*:*:*:*:*:*"},
						}},
					}},
				},
			}}},
		})
	}))
	defer server.Close()

	passer := &Passer{HTTP: server.Client(), NVDBase: server.URL}
	findings, err := passer.Run(context.Background(), []ProductInput{
		{Product: "example", Version: "", Source: "tech_version"},
	}, nil, 50, 50)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(findings) != 1 || findings[0].ID != "CVE-2024-0008" {
		t.Fatalf("unbounded criterion must report for unpinned products: %+v", findings)
	}
}

// TestUnpinnedSuppressesBoundedCriterion pins the flip side: a record
// whose only criterion is version-bounded cannot be an all-version
// advisory, so an unpinned product must stay silent.
func TestUnpinnedSuppressesBoundedCriterion(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(cveWithConfig(
			"CVE-2024-0009",
			"cpe:2.3:a:examplevendor:example:*:*:*:*:*:*:*:*",
			"2.0.0", true,
		))
	}))
	defer server.Close()

	passer := &Passer{HTTP: server.Client(), NVDBase: server.URL}
	findings, err := passer.Run(context.Background(), []ProductInput{
		{Product: "example", Version: "", Source: "tech_version"},
	}, nil, 50, 50)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(findings) != 0 {
		t.Fatalf("bounded criterion must stay silent for unpinned products: %+v", findings)
	}
}

// TestCPEInputMatchesExactCriteria pins the InternetDB path: a CPE
// token matches only the identical vendor/product pair, so the apache
// http_server record is not consumed by a different apache product.
// The record carries no version bounds, so the unpinned CPE product
// reports it under the all-version rule.
func TestCPEInputMatchesExactCriteria(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"vulnerabilities": []map[string]any{{"cve": map[string]any{
				"id":           "CVE-2024-0010",
				"published":    "2024-01-01",
				"descriptions": []map[string]any{{"lang": "en", "value": "d"}},
				"configurations": []map[string]any{
					{"nodes": []map[string]any{
						{"operator": "OR", "negate": false, "cpeMatch": []map[string]any{
							{"vulnerable": true, "criteria": "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*"},
						}},
					}},
				},
			}}},
		})
	}))
	defer server.Close()

	passer := &Passer{HTTP: server.Client(), NVDBase: server.URL}
	findings, err := passer.Run(context.Background(), []ProductInput{
		{Product: "cpe:/a:apache:http_server:2.4.58", Version: "", Source: "internetdb_cpe"},
	}, nil, 50, 50)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(findings) != 1 || findings[0].ID != "CVE-2024-0010" {
		t.Fatalf("identical vendor/product pair must report: %+v", findings)
	}
}

// TestSynonymTableAddsRecall pins the seeded equivalence: the
// apache_httpd token reaches NVD's http_server product segment through
// the synonym table threaded from the product_synonym signature set.
func TestSynonymTableAddsRecall(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(cveWithConfig(
			"CVE-2024-0011",
			"cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*",
			"3.0.0", true,
		))
	}))
	defer server.Close()

	passer := &Passer{
		HTTP:     server.Client(),
		NVDBase:  server.URL,
		Synonyms: cpeSynonyms{"apachehttpd": {"httpserver"}},
	}
	findings, err := passer.Run(context.Background(), []ProductInput{
		{Product: "apache_httpd", Version: "2.4.58", Source: "tech_version"},
	}, nil, 50, 50)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(findings) != 1 || findings[0].ID != "CVE-2024-0011" {
		t.Fatalf("synonym equivalence must report: %+v", findings)
	}
}

// TestNextSynonymRecall pins the live-target spelling gap: the stored
// token "next" must reach NVD's next.js CPE product segment through
// the signature-loaded synonym table, and a nil table must not panic.
func TestNextSynonymRecall(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(cveWithConfig(
			"CVE-2024-0020",
			"cpe:2.3:a:vercel:next.js:*:*:*:*:*:*:*:*",
			"17.0.0", true,
		))
	}))
	defer server.Close()

	passer := &Passer{
		HTTP:     server.Client(),
		NVDBase:  server.URL,
		Synonyms: cpeSynonyms{"next": {"nextjs"}},
	}
	findings, err := passer.Run(context.Background(), []ProductInput{
		{Product: "next", Version: "16.2.0", Source: "tech_version"},
	}, nil, 50, 50)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(findings) != 1 || findings[0].ID != "CVE-2024-0020" {
		t.Fatalf("next.js synonym must report inside the range: %+v", findings)
	}

	bare := &Passer{HTTP: server.Client(), NVDBase: server.URL}
	findings, err = bare.Run(context.Background(), []ProductInput{
		{Product: "next", Version: "16.2.0", Source: "tech_version"},
	}, nil, 50, 50)
	if err != nil {
		t.Fatalf("Run without synonyms: %v", err)
	}
	if len(findings) != 0 {
		t.Fatalf("without the synonym table the spelling gap must drop, not panic: %+v", findings)
	}
}

// TestLegacyCriteriaEmbeddedVersion pins the exact-version reading of
// old-style criteria where the version lives in the CPE string.
func TestLegacyCriteriaEmbeddedVersion(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"vulnerabilities": []map[string]any{{"cve": map[string]any{
				"id":           "CVE-2024-0012",
				"published":    "2024-01-01",
				"descriptions": []map[string]any{{"lang": "en", "value": "d"}},
				"configurations": []map[string]any{
					{"nodes": []map[string]any{
						{"operator": "OR", "negate": false, "cpeMatch": []map[string]any{
							{"vulnerable": true, "criteria": "cpe:2.3:a:examplevendor:example:1.0.0:*:*:*:*:*:*:*"},
						}},
					}},
				},
			}}},
		})
	}))
	defer server.Close()

	passer := &Passer{HTTP: server.Client(), NVDBase: server.URL}
	findings, err := passer.Run(context.Background(), []ProductInput{
		{Product: "example", Version: "1.0.0", Source: "tech_version"},
		{Product: "other-example", Version: "1.0.0", Source: "tech_version"},
	}, nil, 50, 50)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(findings) != 1 || findings[0].ID != "CVE-2024-0012" {
		t.Fatalf("embedded-version criteria must report only the exact version: %+v", findings)
	}
}

// cveWithAffected is one NVD record in the CNA shape: an "affected"
// array instead of CPE configurations, the form 2026-era records ship
// with. versions entries carry their bounds inline; nil versions
// omits the array entirely.
func cveWithAffected(id, cnaProduct string, versions []map[string]any) map[string]any {
	entry := map[string]any{
		"vendor":  "examplevendor",
		"product": cnaProduct,
	}
	if versions != nil {
		entry["versions"] = versions
	}
	return map[string]any{"vulnerabilities": []map[string]any{{"cve": map[string]any{
		"id":        id,
		"published": "2024-01-01",
		"descriptions": []map[string]any{
			{"lang": "en", "value": "d"},
		},
		"affected": []map[string]any{entry},
	}}}}
}

// TestCNABoundsDropPinnedOutsideRange pins the live-target noise class
// that motivated the CNA tier: embed-any-document 2.7.8 against a
// record whose affected entry bounds impact at 2.7.5 must not report,
// even though the keyword search matched the product phrase.
func TestCNABoundsDropPinnedOutsideRange(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(cveWithAffected(
			"CVE-2025-1043",
			"Embed Any Document – Embed PDF, Word, PowerPoint and Excel Files",
			[]map[string]any{
				{"status": "affected", "version": "n/a", "lessThanOrEqual": "2.7.5"},
			},
		))
	}))
	defer server.Close()

	passer := &Passer{HTTP: server.Client(), NVDBase: server.URL}
	findings, err := passer.Run(context.Background(), []ProductInput{
		{Product: "embed-any-document", Version: "2.7.8", Source: "tech_version"},
	}, nil, 50, 50)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(findings) != 0 {
		t.Fatalf("CNA bound above the pinned version must not report: %+v", findings)
	}
}

func TestCNABoundsReportPinnedInsideRange(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(cveWithAffected(
			"CVE-2024-0013",
			"Embed Any Document – Embed PDF, Word, PowerPoint and Excel Files",
			[]map[string]any{
				{"status": "affected", "version": "n/a", "lessThanOrEqual": "2.7.10"},
			},
		))
	}))
	defer server.Close()

	passer := &Passer{HTTP: server.Client(), NVDBase: server.URL}
	findings, err := passer.Run(context.Background(), []ProductInput{
		{Product: "embed-any-document", Version: "2.7.8", Source: "tech_version"},
	}, nil, 50, 50)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(findings) != 1 || findings[0].ID != "CVE-2024-0013" {
		t.Fatalf("pinned version inside the CNA range must report: %+v", findings)
	}
}

// TestCNADropsAdvisoryNamingOtherProduct pins the containment rule:
// verbose CNA display names match by containment, so a token that is
// not a substring of the entry's product name never reports.
func TestCNADropsAdvisoryNamingOtherProduct(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(cveWithAffected(
			"CVE-2024-0014",
			"Atril Document Viewer",
			[]map[string]any{
				{"status": "affected", "version": "n/a", "lessThan": "1.26.3"},
			},
		))
	}))
	defer server.Close()

	passer := &Passer{HTTP: server.Client(), NVDBase: server.URL}
	findings, err := passer.Run(context.Background(), []ProductInput{
		{Product: "embed-any-document", Version: "2.7.8", Source: "tech_version"},
	}, nil, 50, 50)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(findings) != 0 {
		t.Fatalf("CNA entry naming another product must not report: %+v", findings)
	}
}

// TestCNAUnaffectedStatusSkipped pins that known-good range entries
// (status "unaffected") never count as evidence of impact.
func TestCNAUnaffectedStatusSkipped(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(cveWithAffected(
			"CVE-2024-0015",
			"example",
			[]map[string]any{
				{"status": "unaffected", "version": "1.0.0"},
			},
		))
	}))
	defer server.Close()

	passer := &Passer{HTTP: server.Client(), NVDBase: server.URL}
	findings, err := passer.Run(context.Background(), []ProductInput{
		{Product: "example", Version: "1.0.0", Source: "tech_version"},
	}, nil, 50, 50)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(findings) != 0 {
		t.Fatalf("unaffected-status entry must not report: %+v", findings)
	}
}

// TestCNABoundedSuppressesUnpinned pins the conservatism rule on the
// CNA tier: an unpinned product cannot claim a bounded range, the same
// suppression the CPE tier applies.
func TestCNABoundedSuppressesUnpinned(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(cveWithAffected(
			"CVE-2024-0016",
			"example",
			[]map[string]any{
				{"status": "affected", "version": "n/a", "lessThanOrEqual": "2.0.0"},
			},
		))
	}))
	defer server.Close()

	passer := &Passer{HTTP: server.Client(), NVDBase: server.URL}
	findings, err := passer.Run(context.Background(), []ProductInput{
		{Product: "example", Version: "", Source: "tech_version"},
	}, nil, 50, 50)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(findings) != 0 {
		t.Fatalf("unpinned product must not claim a bounded CNA range: %+v", findings)
	}
}

// TestCNAUnboundedReportsUnpinned pins the CNA all-version case: an
// affected entry with no bounds is the record saying every version is
// affected, which the conservatism rule lets unpinned products report.
func TestCNAUnboundedReportsUnpinned(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(cveWithAffected(
			"CVE-2024-0017",
			"example",
			[]map[string]any{
				{"status": "affected", "version": "all"},
			},
		))
	}))
	defer server.Close()

	passer := &Passer{HTTP: server.Client(), NVDBase: server.URL}
	findings, err := passer.Run(context.Background(), []ProductInput{
		{Product: "example", Version: "", Source: "tech_version"},
	}, nil, 50, 50)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(findings) != 1 || findings[0].ID != "CVE-2024-0017" {
		t.Fatalf("unpinned product must report an unbounded CNA range: %+v", findings)
	}
}

// TestConfigOverridesCNAWhenNamingProduct pins the tier order: a CPE
// configuration that names the product decides even when a CNA array
// disagrees; NVD's curated enrichment wins over the assigning source.
func TestConfigOverridesCNAWhenNamingProduct(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"vulnerabilities": []map[string]any{{"cve": map[string]any{
				"id":           "CVE-2024-0018",
				"published":    "2024-01-01",
				"descriptions": []map[string]any{{"lang": "en", "value": "d"}},
				"configurations": []map[string]any{
					{"nodes": []map[string]any{
						{"operator": "OR", "negate": false, "cpeMatch": []map[string]any{
							{
								"vulnerable":          true,
								"criteria":            "cpe:2.3:a:examplevendor:example:*:*:*:*:*:*:*:*",
								"versionEndExcluding": "2.0.0",
							},
						}},
					}},
				},
				"affected": []map[string]any{
					{"vendor": "examplevendor", "product": "example", "versions": []map[string]any{
						{"status": "affected", "version": "all"},
					}},
				},
			}}},
		})
	}))
	defer server.Close()

	passer := &Passer{HTTP: server.Client(), NVDBase: server.URL}
	findings, err := passer.Run(context.Background(), []ProductInput{
		{Product: "example", Version: "2.7.8", Source: "tech_version"},
	}, nil, 50, 50)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(findings) != 0 {
		t.Fatalf("CPE configuration naming the product must decide over CNA: %+v", findings)
	}
}

// TestCNAFallbackWhenConfigNamesOtherProduct pins the remaining tier
// gap: a CPE configuration naming only other products does not veto
// the CNA array, which then decides on its own evidence.
func TestCNAFallbackWhenConfigNamesOtherProduct(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"vulnerabilities": []map[string]any{{"cve": map[string]any{
				"id":           "CVE-2024-0019",
				"published":    "2024-01-01",
				"descriptions": []map[string]any{{"lang": "en", "value": "d"}},
				"configurations": []map[string]any{
					{"nodes": []map[string]any{
						{"operator": "OR", "negate": false, "cpeMatch": []map[string]any{
							{
								"vulnerable":          true,
								"criteria":            "cpe:2.3:a:other:other_product:*:*:*:*:*:*:*:*",
								"versionEndExcluding": "2.0.0",
							},
						}},
					}},
				},
				"affected": []map[string]any{
					{"vendor": "examplevendor", "product": "example", "versions": []map[string]any{
						{"status": "affected", "version": "n/a", "lessThanOrEqual": "2.7.10"},
					}},
				},
			}}},
		})
	}))
	defer server.Close()

	passer := &Passer{HTTP: server.Client(), NVDBase: server.URL}
	findings, err := passer.Run(context.Background(), []ProductInput{
		{Product: "example", Version: "2.7.8", Source: "tech_version"},
	}, nil, 50, 50)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(findings) != 1 || findings[0].ID != "CVE-2024-0019" {
		t.Fatalf("CNA array must decide when the CPE configuration names another product: %+v", findings)
	}
}

// An AND node whose CpeMatch list never names the product decides
// nothing: the record's configuration never spoke about this product,
// so the record drops regardless of the node's other criteria.
func TestANDNodeWithoutProductMatchDrops(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"vulnerabilities": []map[string]any{{"cve": map[string]any{
				"id":           "CVE-2024-0020",
				"published":    "2024-01-01",
				"descriptions": []map[string]any{{"lang": "en", "value": "d"}},
				"configurations": []map[string]any{
					{"nodes": []map[string]any{
						{"operator": "AND", "negate": false, "cpeMatch": []map[string]any{
							{
								"vulnerable":          true,
								"criteria":            "cpe:2.3:a:other:other_product:*:*:*:*:*:*:*:*",
								"versionEndExcluding": "2.0.0",
							},
						}},
					}},
				},
			}}},
		})
	}))
	defer server.Close()

	passer := &Passer{HTTP: server.Client(), NVDBase: server.URL}
	findings, err := passer.Run(context.Background(), []ProductInput{
		{Product: "example", Version: "1.0.0", Source: "tech_version"},
	}, nil, 50, 50)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(findings) != 0 {
		t.Fatalf("AND node naming no product match must drop the record: %+v", findings)
	}
}

func TestCompareVersions(t *testing.T) {
	cases := []struct {
		left, right string
		want        int
	}{
		{"5.3.2", "5.3.2", 0},
		{"6.1.3", "5.3.2", 1},
		{"5.3.1", "5.3.2", -1},
		{"5.3", "5.3.0", 0},
		{"5.10", "5.9", 1},
		{"7.0.8", "6.7.1", 1},
		{"2.4.58", "2.4.57", 1},
		// Semver pre-release ordering: the bare number sits above any
		// suffixed variant.
		{"1.0.0", "1.0.0-rc1", 1},
		{"1.0.0-rc1", "1.0.0", -1},
		{"1.0.0-beta", "1.0.0-rc1", -1},
		{"1.0", "1.0.0-rc1", 1},
	}
	for _, testCase := range cases {
		got := compareVersions(testCase.left, testCase.right)
		if got != testCase.want {
			t.Fatalf("compareVersions(%q, %q) = %d, want %d",
				testCase.left, testCase.right, got, testCase.want)
		}
	}
}

// TestOSVQuerySendsPinnedVersion pins that bundle_dep matching is
// range-accurate: the version rides along on the querybatch entry.
func TestOSVQuerySendsPinnedVersion(t *testing.T) {
	var body map[string]any
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&body)
		_, _ = w.Write([]byte(`{"results":[{"vulns":[]}]}`))
	}))
	defer server.Close()

	passer := &Passer{HTTP: server.Client(), OSVBase: server.URL}
	_, err := passer.osvBatch(context.Background(), []string{"example"}, []string{"1.2.3"})
	if err != nil {
		t.Fatalf("osvBatch: %v", err)
	}
	queries, ok := body["queries"].([]any)
	if !ok || len(queries) != 1 {
		t.Fatalf("queries wrong: %+v", body)
	}
	query := queries[0].(map[string]any)
	if query["version"] != "1.2.3" {
		t.Fatalf("pinned version must ride on the query: %+v", query)
	}
}

func contains(values []string, want string) bool {
	for _, value := range values {
		if strings.EqualFold(value, want) {
			return true
		}
	}
	return false
}
