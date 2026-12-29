package jobs

import (
	"context"
	"crypto/tls"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/forria64/sever/internal/config"
	"github.com/forria64/sever/internal/enum"
	"github.com/forria64/sever/internal/fetch"
	"github.com/forria64/sever/internal/gate"
	"github.com/forria64/sever/internal/scope"
	"github.com/forria64/sever/internal/signatures"
	"github.com/forria64/sever/internal/store"
)

// enumTestRunner builds a StageRunner whose fetch client dials the
// test server for every host, so requests keep their real hostname
// while reaching the fixture.
func enumTestRunner(t *testing.T, server *httptest.Server) (*store.DB, *StageRunner) {
	t.Helper()
	cfg, err := config.LoadDefault()
	if err != nil {
		t.Fatal(err)
	}
	cfg.Enum.MaxRequestsPerSecond = 1000
	cfg.Enum.Jitter = 0
	st, err := store.New(filepath.Join(t.TempDir(), "targets"))
	if err != nil {
		t.Fatal(err)
	}
	configureTestLogLimits(t, st)
	db, err := st.Open(context.Background(), "example.com")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	client := fetch.New(fetch.Config{
		UserAgent: "sever-test", Timeout: 5 * time.Second, MaxBodyBytes: 65536,
	})
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
		},
	}
	client.HTTP.Transport = transport
	runner := &StageRunner{Deps: StageDeps{
		Config: cfg, Sigs: &signatures.Sets{}, Fetch: client, Logger: slog.Default(),
	}}
	return db, runner
}

func runStageEnum(
	runner *StageRunner, ctx context.Context, db *store.DB, domain string,
	runID int64, progress Progress, decisions []gate.Decision, matcher scope.Matcher,
) error {
	cfg := runner.Deps.Config.Enum
	return enum.Run(ctx, enum.StageInput{
		DB: db, RunID: runID, Target: domain, Progress: progress,
		Fetch: runner.Deps.Fetch, Sigs: runner.Deps.Sigs, Matcher: matcher, Decisions: decisions,
		Limits: enum.StageLimits{
			Enabled:        cfg.Enabled,
			MaxHosts:       cfg.MaxHosts,
			MaxRequests:    cfg.MaxRequests,
			BaselineProbes: cfg.BaselineProbes,
			MaxBodyBytes:   cfg.MaxBodyBytes,
			RatePerSecond:  cfg.MaxRequestsPerSecond,
			Burst:          cfg.Burst,
			Jitter:         cfg.Jitter,
		},
	})
}

func TestStageEnumRecordsWordlistHits(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/admin" {
			_, _ = w.Write([]byte("<html>admin panel</html>"))
			return
		}
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte("not found"))
	}))
	t.Cleanup(server.Close)
	db, runner := enumTestRunner(t, server)
	runner.Deps.Sigs = &signatures.Sets{EnumPaths: []signatures.EnumPath{
		{Name: "admin", Path: "/admin"},
		{Name: "missing", Path: "/missing"},
	}}
	ctx := context.Background()
	runID, err := db.StartRun(ctx, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	matcher, err := scope.Parse(nil, nil, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	decisions := []gate.Decision{{Hostname: "api.example.com", Action: gate.ActionFull}}
	progress := Progress{Store: db, RunID: runID, Logger: slog.Default()}
	if err := runStageEnum(runner, ctx, db, "example.com", runID, progress, decisions, matcher); err != nil {
		t.Fatalf("stageEnum: %v", err)
	}
	rows, err := db.ListEnumPaths(ctx, "", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 {
		t.Fatalf("rows = %+v, want one hit", rows)
	}
	row := rows[0]
	if row.Hostname != "api.example.com" || row.Path != "/admin" ||
		row.StatusCode != 200 || row.BaselineStatus != 404 || row.Kind != "content" {
		t.Fatalf("row = %+v", row)
	}
}

func TestStageEnumSkipsWithoutSignaturePaths(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(server.Close)
	db, runner := enumTestRunner(t, server)
	ctx := context.Background()
	runID, err := db.StartRun(ctx, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	matcher, err := scope.Parse(nil, nil, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	decisions := []gate.Decision{{Hostname: "api.example.com", Action: gate.ActionFull}}
	progress := Progress{Store: db, RunID: runID, Logger: slog.Default()}
	if err := runStageEnum(runner, ctx, db, "example.com", runID, progress, decisions, matcher); err != nil {
		t.Fatalf("stageEnum: %v", err)
	}
	rows, err := db.ListEnumPaths(ctx, "", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 0 {
		t.Fatalf("rows = %+v, want none without enum_path entries", rows)
	}
	events, _, err := db.ListLogEvents(ctx, store.LogFilter{ServerRunID: &runID, Query: "[enum]", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 0 {
		t.Fatalf("enum stage logged without signature paths: %+v", events)
	}
}

func TestStageEnumAppliesHostCap(t *testing.T) {
	var mu sync.Mutex
	seen := map[string]bool{}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen[r.Host] = true
		mu.Unlock()
		if r.URL.Path == "/admin" {
			_, _ = w.Write([]byte("admin panel"))
			return
		}
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte("not found"))
	}))
	t.Cleanup(server.Close)
	db, runner := enumTestRunner(t, server)
	runner.Deps.Config.Enum.MaxHosts = 1
	runner.Deps.Sigs = &signatures.Sets{EnumPaths: []signatures.EnumPath{
		{Name: "admin", Path: "/admin"},
	}}
	ctx := context.Background()
	runID, err := db.StartRun(ctx, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	matcher, err := scope.Parse(nil, nil, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	decisions := []gate.Decision{
		{Hostname: "beta.example.com", Action: gate.ActionFull},
		{Hostname: "alpha.example.com", Action: gate.ActionFull},
	}
	progress := Progress{Store: db, RunID: runID, Logger: slog.Default()}
	if err := runStageEnum(runner, ctx, db, "example.com", runID, progress, decisions, matcher); err != nil {
		t.Fatalf("stageEnum: %v", err)
	}
	rows, err := db.ListEnumPaths(ctx, "", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].Hostname != "alpha.example.com" {
		t.Fatalf("rows = %+v, want only the first host under the cap", rows)
	}
	mu.Lock()
	defer mu.Unlock()
	if seen["beta.example.com"] || !seen["alpha.example.com"] {
		t.Fatalf("seen hosts = %v, want only alpha.example.com", seen)
	}
}

func TestStageEnumProgressReflectsEarlyStop(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte("not found"))
	}))
	t.Cleanup(server.Close)
	db, runner := enumTestRunner(t, server)
	runner.Deps.Config.Enum.MaxRequests = 3
	runner.Deps.Config.Enum.BaselineProbes = 2
	runner.Deps.Sigs = &signatures.Sets{EnumPaths: []signatures.EnumPath{
		{Name: "missing", Path: "/missing"},
	}}
	ctx := context.Background()
	runID, err := db.StartRun(ctx, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	matcher, err := scope.Parse(nil, nil, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	decisions := []gate.Decision{
		{Hostname: "alpha.example.com", Action: gate.ActionFull},
		{Hostname: "beta.example.com", Action: gate.ActionFull},
	}
	progress := Progress{Store: db, RunID: runID, Logger: slog.Default()}
	if err := runStageEnum(runner, ctx, db, "example.com", runID, progress, decisions, matcher); err != nil {
		t.Fatalf("stageEnum: %v", err)
	}
	run, err := db.LatestRun(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if run.Stage != "enum" || run.Done != 1 || run.Total != 2 {
		t.Fatalf("run progress = %s %d/%d, want enum 1/2", run.Stage, run.Done, run.Total)
	}
}
