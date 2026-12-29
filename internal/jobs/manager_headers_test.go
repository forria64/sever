package jobs

import (
	"context"
	"io"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/forria64/sever/internal/config"
	"github.com/forria64/sever/internal/fetch"
	"github.com/forria64/sever/internal/store"
)

type headerRegistration struct {
	apex    string
	headers []fetch.Header
	allowed func(host string) bool
}

type fakeTargetHeaders struct {
	mu      sync.Mutex
	active  map[string]headerRegistration
	removes []string
}

func newFakeTargetHeaders() *fakeTargetHeaders {
	return &fakeTargetHeaders{active: map[string]headerRegistration{}}
}

func (f *fakeTargetHeaders) Add(apex string, headers []fetch.Header, allowed func(host string) bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.active[apex] = headerRegistration{
		apex: apex, headers: append([]fetch.Header(nil), headers...), allowed: allowed,
	}
}

func (f *fakeTargetHeaders) Remove(apex string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.active, apex)
	f.removes = append(f.removes, apex)
}

func (f *fakeTargetHeaders) get(apex string) (headerRegistration, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	reg, ok := f.active[apex]
	return reg, ok
}

type blockingRunner struct {
	started chan struct{}
	release chan struct{}
}

func newBlockingRunner() *blockingRunner {
	return &blockingRunner{started: make(chan struct{}), release: make(chan struct{})}
}

func (r *blockingRunner) Run(
	ctx context.Context, _ *store.DB, _ Domain, _ int64,
	_ []string, _ []string, _ Progress,
) error {
	close(r.started)
	select {
	case <-r.release:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func waitRunnerStarted(t *testing.T, runner *blockingRunner) {
	t.Helper()
	select {
	case <-runner.started:
	case <-time.After(5 * time.Second):
		t.Fatal("run did not start")
	}
}

func newManagerTestHarness(t *testing.T) (*Manager, *fakeTargetHeaders) {
	t.Helper()
	cfg, err := config.LoadDefault()
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	configureTestLogLimits(t, st)
	manager := NewManager(st, cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	fake := newFakeTargetHeaders()
	manager.TargetHeaders = fake
	return manager, fake
}

func TestSpawnValidatesResearcherHeaders(t *testing.T) {
	manager, _ := newManagerTestHarness(t)
	_, err := manager.Spawn(context.Background(), newBlockingRunner(), "example.com",
		nil, nil, []store.ResearcherHeader{{Name: "Bad Header", Value: "x"}})
	if err == nil {
		t.Fatal("malformed researcher header must fail Spawn")
	}
	domains, err := manager.store.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(domains) != 0 {
		t.Fatalf("invalid headers must not create a target: %v", domains)
	}
}

func TestSpawnValidatesStoredResearcherHeaders(t *testing.T) {
	manager, _ := newManagerTestHarness(t)
	ctx := context.Background()
	db, err := manager.store.Open(ctx, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SetResearcherHeaders(ctx,
		[]store.ResearcherHeader{{Name: "Bad Header", Value: "x"}}, 0); err != nil {
		_ = db.Close()
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := manager.Spawn(ctx, newBlockingRunner(), "example.com", nil, nil, nil); err == nil {
		t.Fatal("stored malformed researcher header must fail Spawn")
	}
}

func TestSpawnRegistersStoredHeadersAndScope(t *testing.T) {
	manager, fake := newManagerTestHarness(t)
	ctx := context.Background()
	first := newBlockingRunner()
	result, err := manager.Spawn(ctx, first, "example.com",
		[]string{"*.example.com", "192.0.2.0/24"}, nil,
		[]store.ResearcherHeader{{Name: "X-HackerOne-Research", Value: "h1username"}})
	if err != nil {
		t.Fatalf("Spawn: %v", err)
	}
	domain := result.Domain
	waitRunnerStarted(t, first)
	reg, ok := fake.get(string(domain))
	if !ok {
		t.Fatal("run did not register researcher headers")
	}
	if len(reg.headers) != 1 || reg.headers[0].Name != "X-HackerOne-Research" ||
		reg.headers[0].Value != "h1username" {
		t.Fatalf("registered headers = %+v", reg.headers)
	}
	if reg.allowed == nil || !reg.allowed("api.example.com") || reg.allowed("example.com") ||
		!reg.allowed("192.0.2.9") || reg.allowed("198.51.100.1") || reg.allowed("api.other.org") {
		t.Fatal("header scope predicate does not match the accepted scope")
	}
	close(first.release)
	manager.Cancel(domain)
	if _, ok := fake.get(string(domain)); ok {
		t.Fatal("headers stayed registered after the run exited")
	}

	second := newBlockingRunner()
	if _, err := manager.Spawn(ctx, second, "example.com", nil, nil, nil); err != nil {
		t.Fatalf("second Spawn: %v", err)
	}
	waitRunnerStarted(t, second)
	reg, ok = fake.get(string(domain))
	if !ok {
		t.Fatal("omitted headers did not reuse the stored set")
	}
	if len(reg.headers) != 1 || reg.headers[0].Value != "h1username" {
		t.Fatalf("stored headers not registered: %+v", reg.headers)
	}
	if reg.allowed == nil || !reg.allowed("api.example.com") || !reg.allowed("192.0.2.9") {
		t.Fatal("stored scope predicate lost on the second run")
	}
	close(second.release)
	manager.Cancel(domain)
}
