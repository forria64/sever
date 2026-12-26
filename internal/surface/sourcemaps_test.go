package surface

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/forria64/sever/internal/extract"
	"github.com/forria64/sever/internal/fetch"
	"github.com/forria64/sever/internal/pacing"
	"github.com/forria64/sever/internal/signatures"
	"github.com/forria64/sever/internal/store"
)

type mapCall struct {
	record store.SourceMap
	body   []byte
}

type mapMiner struct {
	maps   []mapCall
	absent []string
}

func (m *mapMiner) Page(_ context.Context, _ store.Page, _ extract.Harvested) {}
func (m *mapMiner) Bundle(
	_ context.Context, _, _ string, _ []byte, _ int, _ bool, _ string,
) {
}
func (m *mapMiner) SourceMap(_ context.Context, record store.SourceMap, body []byte) {
	m.maps = append(m.maps, mapCall{record: record, body: body})
}
func (m *mapMiner) SourceMapAbsent(_ context.Context, bundleURL string) {
	m.absent = append(m.absent, bundleURL)
}
func (m *mapMiner) Doc(_ context.Context, _ store.Doc)                 {}
func (m *mapMiner) TechVersion(_ context.Context, _ store.TechVersion) {}
func (m *mapMiner) Cat(_ context.Context, _ store.CatRow)              {}

func testMapCrawler(
	client *fetch.Client, miner *mapMiner, mapCap int64, mapBudget int,
) *Crawler {
	limits := Limits{
		SourceMapBodyMaxBytes: mapCap,
		MaxSecrets:            10,
		BundleBodyMaxBytes:    1 << 20,
	}
	return NewCrawler(client, &signatures.Sets{}, limits, miner, nil, mapBudget)
}

func TestMineSourceMapStoresExternalBody(t *testing.T) {
	mapBody := []byte(`{"version":3,"sources":["a.js"],"sourcesContent":["const x = 1;"]}`)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/app.js.map" {
			_, _ = w.Write(mapBody)
			return
		}
		http.NotFound(w, r)
	}))
	defer server.Close()
	client := fetch.New(fetch.Config{Timeout: 5 * time.Second, MaxBodyBytes: 1 << 20})
	miner := &mapMiner{}
	crawler := testMapCrawler(client, miner, int64(len(mapBody)), 5)
	bundleURL := server.URL + "/app.js"
	bundle := []byte("console.log(1)\n//# sourceMappingURL=/app.js.map")
	crawler.mineSourceMap(context.Background(), pacing.NewThrottle(1000, 10, 0),
		extract.URLHost(bundleURL), bundleURL, bundle)
	if len(miner.maps) != 1 || len(miner.maps[0].body) != len(mapBody) {
		t.Fatalf("external map callback wrong: %+v", miner.maps)
	}
	if miner.maps[0].record.MapURL != server.URL+"/app.js.map" ||
		miner.maps[0].record.StatusCode != http.StatusOK ||
		miner.maps[0].record.Error != "" {
		t.Fatalf("external map record wrong: %+v", miner.maps[0].record)
	}
	if len(miner.absent) != 0 {
		t.Fatalf("unexpected absent callback: %v", miner.absent)
	}
}

func TestMineSourceMapReportsTruncatedBody(t *testing.T) {
	longBody := []byte(`{"version":3,"sources":["` + strings.Repeat("x", 64) + `"]}`)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(longBody)
	}))
	defer server.Close()
	client := fetch.New(fetch.Config{Timeout: 5 * time.Second, MaxBodyBytes: 1 << 20})
	miner := &mapMiner{}
	crawler := testMapCrawler(client, miner, 16, 5)
	bundleURL := server.URL + "/app.js"
	crawler.mineSourceMap(context.Background(), pacing.NewThrottle(1000, 10, 0),
		extract.URLHost(bundleURL), bundleURL,
		[]byte("console.log(1)\n//# sourceMappingURL=/app.js.map"))
	if len(miner.maps) != 1 || miner.maps[0].body != nil {
		t.Fatalf("truncated map callback wrong: %+v", miner.maps)
	}
	if !strings.Contains(miner.maps[0].record.Error, "16") ||
		!strings.Contains(miner.maps[0].record.Error, "exceeded") {
		t.Fatalf("truncated map error = %q", miner.maps[0].record.Error)
	}
}

func TestMineSourceMapReportsExternalFetchError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	server.Close()
	client := fetch.New(fetch.Config{Timeout: 5 * time.Second, MaxBodyBytes: 1 << 20})
	miner := &mapMiner{}
	crawler := testMapCrawler(client, miner, 1<<20, 5)
	bundleURL := server.URL + "/app.js"
	crawler.mineSourceMap(context.Background(), pacing.NewThrottle(1000, 10, 0),
		extract.URLHost(bundleURL), bundleURL,
		[]byte("console.log(1)\n//# sourceMappingURL=/app.js.map"))
	if len(miner.maps) != 1 || miner.maps[0].body != nil {
		t.Fatalf("external fetch error callback wrong: %+v", miner.maps)
	}
	if miner.maps[0].record.MapURL != server.URL+"/app.js.map" ||
		miner.maps[0].record.Error == "" {
		t.Fatalf("external fetch error record wrong: %+v", miner.maps[0].record)
	}
	if len(miner.absent) != 0 {
		t.Fatalf("unexpected absent callback: %v", miner.absent)
	}
}

func TestMineSourceMapBudgetExhaustedFiresNoCallback(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"version":3}`))
	}))
	defer server.Close()
	client := fetch.New(fetch.Config{Timeout: 5 * time.Second, MaxBodyBytes: 1 << 20})
	miner := &mapMiner{}
	crawler := testMapCrawler(client, miner, 1<<20, 0)
	bundleURL := server.URL + "/app.js"
	crawler.mineSourceMap(context.Background(), pacing.NewThrottle(1000, 10, 0),
		extract.URLHost(bundleURL), bundleURL,
		[]byte("console.log(1)\n//# sourceMappingURL=/app.js.map"))
	if len(miner.maps) != 0 || len(miner.absent) != 0 {
		t.Fatalf("budget exhaustion must fire no callback: maps=%+v absent=%v",
			miner.maps, miner.absent)
	}
}

func TestMineSourceMapHandlesInline(t *testing.T) {
	client := fetch.New(fetch.Config{Timeout: 5 * time.Second, MaxBodyBytes: 1 << 20})
	validMap := `{"version":3,"sources":["a.js"]}`
	miner := &mapMiner{}
	crawler := testMapCrawler(client, miner, 1<<20, 5)
	inline := []byte("//# sourceMappingURL=data:application/json;base64," +
		base64.StdEncoding.EncodeToString([]byte(validMap)))
	crawler.mineSourceMap(context.Background(), pacing.NewThrottle(1000, 10, 0),
		"example.com", "https://example.com/app.js", inline)
	if len(miner.maps) != 1 || string(miner.maps[0].body) != validMap ||
		miner.maps[0].record.Error != "" {
		t.Fatalf("valid inline map callback wrong: %+v", miner.maps)
	}
}

func TestMineSourceMapHandlesMalformedInline(t *testing.T) {
	client := fetch.New(fetch.Config{Timeout: 5 * time.Second, MaxBodyBytes: 1 << 20})
	miner := &mapMiner{}
	crawler := testMapCrawler(client, miner, 1<<20, 5)
	malformed := []byte("//# sourceMappingURL=data:application/json;base64," +
		base64.StdEncoding.EncodeToString([]byte("not json")))
	crawler.mineSourceMap(context.Background(), pacing.NewThrottle(1000, 10, 0),
		"example.com", "https://example.com/app.js", malformed)
	if len(miner.maps) != 1 || miner.maps[0].body != nil ||
		miner.maps[0].record.Error == "" {
		t.Fatalf("malformed inline map callback wrong: %+v", miner.maps)
	}
}

func TestMineSourceMapMarksAbsentForMissingOffHostAndEmpty(t *testing.T) {
	client := fetch.New(fetch.Config{Timeout: 5 * time.Second, MaxBodyBytes: 1 << 20})
	cases := []struct {
		name string
		body []byte
	}{
		{name: "empty body", body: nil},
		{name: "no comment", body: []byte("console.log(1)")},
		{
			name: "off host",
			body: []byte("console.log(1)\n//# sourceMappingURL=https://other.example.org/app.js.map"),
		},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			miner := &mapMiner{}
			crawler := testMapCrawler(client, miner, 1<<20, 5)
			crawler.mineSourceMap(context.Background(), pacing.NewThrottle(1000, 10, 0),
				"example.com", "https://example.com/app.js", test.body)
			if len(miner.maps) != 0 || len(miner.absent) != 1 ||
				miner.absent[0] != "https://example.com/app.js" {
				t.Fatalf("absent callback wrong: maps=%+v absent=%v", miner.maps, miner.absent)
			}
		})
	}
}

func TestMineBundleNonJSReturnMarksMapAbsent(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("plain text body"))
	}))
	defer server.Close()
	client := fetch.New(fetch.Config{Timeout: 5 * time.Second, MaxBodyBytes: 1 << 20})
	miner := &mapMiner{}
	crawler := testMapCrawler(client, miner, 1<<20, 5)
	budget := 1
	bundleURL := server.URL + "/asset"
	crawler.mineBundle(context.Background(), pacing.NewThrottle(1000, 10, 0),
		extract.URLHost(bundleURL), bundleURL, map[string]bool{}, &budget)
	if len(miner.absent) != 1 || miner.absent[0] != bundleURL {
		t.Fatalf("non-JS bundle must mark map absent: %+v", miner.absent)
	}
}

func TestMineBundleFetchErrorMarksMapAbsent(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	server.Close()
	client := fetch.New(fetch.Config{Timeout: 5 * time.Second, MaxBodyBytes: 1 << 20})
	miner := &mapMiner{}
	crawler := testMapCrawler(client, miner, 1<<20, 5)
	budget := 1
	bundleURL := server.URL + "/app.js"
	crawler.mineBundle(context.Background(), pacing.NewThrottle(1000, 10, 0),
		extract.URLHost(bundleURL), bundleURL, map[string]bool{}, &budget)
	if len(miner.maps) != 1 || miner.maps[0].body != nil ||
		miner.maps[0].record.Error == "" || len(miner.absent) != 0 {
		t.Fatalf("bundle fetch error must record error without absent: maps=%+v absent=%v",
			miner.maps, miner.absent)
	}
}
