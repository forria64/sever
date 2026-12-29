package spec

import (
	"context"
	"crypto/tls"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/forria64/sever/internal/fetch"
	"github.com/forria64/sever/internal/gate"
	"github.com/forria64/sever/internal/scope"
	"github.com/forria64/sever/internal/signatures"
	"github.com/forria64/sever/internal/store"
)

type specTestProgress struct {
	mu     sync.Mutex
	events []string
}

func (p *specTestProgress) SetStage(context.Context, string, int, int) {}

func (p *specTestProgress) Logf(
	_ context.Context, _ string, level string, _ string, event string,
	format string, args ...any,
) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.events = append(p.events, level+" "+event+" "+fmt.Sprintf(format, args...))
}

func (p *specTestProgress) has(substr string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, event := range p.events {
		if strings.Contains(event, substr) {
			return true
		}
	}
	return false
}

type rewriteTransport struct {
	target string
	base   *http.Transport
}

func (t rewriteTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	clone := req.Clone(req.Context())
	clone.URL.Scheme = "https"
	clone.URL.Host = t.target
	clone.Host = t.target
	return t.base.RoundTrip(clone)
}

func runSpecStageForTest(
	t *testing.T, body string, maxRoutes, paramsCap int,
) (*specTestProgress, *store.DB, int64) {
	t.Helper()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(server.Close)
	client := fetch.New(fetch.Config{Timeout: 5 * time.Second, MaxBodyBytes: 1 << 20})
	client.HTTP.Transport = rewriteTransport{
		target: strings.TrimPrefix(server.URL, "https://"),
		base:   &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}},
	}
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	db, err := st.Open(ctx, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	runID, err := db.StartRun(ctx, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	matcher, err := scope.Parse(nil, nil, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	sigs := &signatures.Sets{APISpecPaths: []signatures.APISpecPath{{
		Name: "openapi", Path: "/openapi.json", Kind: "openapi",
	}}}
	progress := &specTestProgress{}
	err = Run(ctx, StageInput{
		DB: db, RunID: runID, Target: "example.com", Progress: progress,
		Fetch: client, Sigs: sigs, Matcher: matcher,
		Decisions: []gate.Decision{{
			Hostname: "api.example.com", Class: gate.ClassCustomer, Action: gate.ActionFull,
		}},
		Limits: SpecProbeLimits{
			Enabled: true, MaxBodyBytes: 1 << 20, MaxRoutes: maxRoutes,
			MaxParamsPerRoute: 10, RatePerSecond: 1000, Burst: 10,
		},
		ParamsCap: paramsCap,
	})
	if err != nil {
		t.Fatalf("spec.Run: %v", err)
	}
	return progress, db, runID
}

func TestStageRunWarnsOnRouteCap(t *testing.T) {
	body := `{"openapi":"3.0.3","info":{"title":"T","version":"1"},` +
		`"paths":{"/a":{"get":{}},"/b":{"get":{}}}}`
	progress, _, _ := runSpecStageForTest(t, body, 1, 100)
	if !progress.has("spec coverage truncated") || !progress.has("routes=1") {
		t.Fatalf("missing route cap warning: %v", progress.events)
	}
}

func TestStageRunWarnsOnParamsCap(t *testing.T) {
	body := `{"openapi":"3.0.3","info":{"title":"T","version":"1"},` +
		`"paths":{"/a":{"get":{"parameters":[` +
		`{"name":"one","in":"query"},{"name":"two","in":"query"}]}}}}`
	progress, _, _ := runSpecStageForTest(t, body, 100, 1)
	if !progress.has("spec params cap applied") || !progress.has("1 params skipped") {
		t.Fatalf("missing params cap warning: %v", progress.events)
	}
}

func TestSpecParamsWithinCapDoesNotOvercountDuplicates(t *testing.T) {
	params := []store.PageParam{
		{Name: "one", Location: "query"},
		{Name: "two", Location: "query"},
		{Name: "one", Location: "query"},
		{Name: "two", Location: "query"},
		{Name: "three", Location: "query"},
	}
	kept, skipped := specParamsWithinCap(params, 2)
	if len(kept) != 2 || skipped != 1 {
		t.Fatalf("kept=%d skipped=%d, want 2/1", len(kept), skipped)
	}
}
