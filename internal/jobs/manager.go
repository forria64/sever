// Package jobs owns the run lifecycle: registry keyed by domain, the
// one-job-at-a-time limit, spawn, cancel, resume, and restart
// recovery. jobs composes the stage packages and issues the outbound
// calls they need; each stage is idempotent per host so resume is a
// query over completed records.
package jobs

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"
	"sync"
	"time"
	"unicode"

	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"

	"github.com/forria64/sever/internal/config"
	"github.com/forria64/sever/internal/fetch"
	"github.com/forria64/sever/internal/scope"
	"github.com/forria64/sever/internal/stagekit"
	"github.com/forria64/sever/internal/store"
)

// scopeEntriesToStore parses the run's scope entries into store rows.
// Entries are validated upstream; a parse failure here fails loudly.
func scopeEntriesToStore(includes, excludes []string, apex string, runID int64) ([]store.ScopeEntry, error) {
	matcher, err := scope.Parse(includes, excludes, apex)
	if err != nil {
		return nil, err
	}
	parsed := matcher.Entries()
	out := make([]store.ScopeEntry, 0, len(parsed))
	for _, entry := range parsed {
		out = append(out, store.ScopeEntry{
			Entry: entry.Text, Kind: string(entry.Kind), Mode: string(entry.Mode),
			SetRunID: runID,
		})
	}
	return out, nil
}

// Domain is the validated, normalized target identity.
type Domain string

// NormalizeDomain validates and normalizes user input before anything
// touches the filesystem: lowercase, trailing dot stripped, IDNA
// encoded, path separators rejected, PSL promotion to apex.
func NormalizeDomain(input string) (Domain, error) {
	cleaned := strings.ToLower(strings.TrimSpace(input))
	cleaned = strings.TrimSuffix(cleaned, ".")
	if cleaned == "" {
		return "", fmt.Errorf("empty domain")
	}
	if strings.ContainsAny(cleaned, " /\\:*?\"<>|@#%") {
		return "", fmt.Errorf("invalid domain %q", input)
	}
	if strings.ContainsFunc(cleaned, func(r rune) bool { return r < 0x20 || r == 0x7f || r == unicode.ReplacementChar }) {
		return "", fmt.Errorf("invalid domain %q", input)
	}
	ascii, err := idnaASCII(cleaned)
	if err != nil {
		return "", fmt.Errorf("invalid domain %q: %w", input, err)
	}
	cleaned = ascii
	apex, err := publicsuffix.EffectiveTLDPlusOne(cleaned)
	if err != nil {
		return "", fmt.Errorf("invalid domain %q: %w", input, err)
	}
	return Domain(apex), nil
}

// idnaASCII converts a domain to its ASCII (punycode) form. A domain
// that fails IDNA encoding is not a domain: the error is the result,
// never a pass-through of the unvalidated input.
func idnaASCII(domain string) (string, error) {
	ascii, err := idna.Lookup.ToASCII(domain)
	if err != nil {
		return "", err
	}
	return ascii, nil
}

// Status is one run's observable state: the state, the current stage,
// and that stage's single reusable counter.
type Status struct {
	Domain    string
	RunID     int64
	State     string
	Stage     string
	Done      int
	Total     int
	StartedAt string
}

// Manager owns the registry and the store.
type Manager struct {
	store  *store.Store
	cfg    *config.Config
	logger *slog.Logger
	// TargetHeaders feeds the shared fetch client's header provider.
	// The composition root wires it; nil disables registration.
	TargetHeaders TargetHeaders

	mu          sync.Mutex
	deleteAllMu sync.Mutex
	running     map[Domain]*runHandle
	sem         chan struct{}
}

type runHandle struct {
	cancel context.CancelFunc
	done   chan struct{}
	runID  int64
}

// NewManager builds the registry.
func NewManager(targetStore *store.Store, cfg *config.Config, logger *slog.Logger) *Manager {
	return &Manager{
		store:   targetStore,
		cfg:     cfg,
		logger:  logger,
		running: map[Domain]*runHandle{},
		sem:     make(chan struct{}, cfg.Jobs.MaxConcurrentJobs),
	}
}

// Runner builds and drives one run's stages. The jobs package defines
// the seam; the composition wires the real stage implementations.
// scope carries the run's include entries and scopeExclude the
// exclusions; both empty means the apex default or, when the target
// database carries a previous run's scope, that stored set.
type Runner interface {
	Run(
		ctx context.Context, db *store.DB, domain Domain, runID int64,
		scopeIncludes, scopeExclude []string, progress Progress,
	) error
}

// TargetHeaders registers the live per-target researcher headers with
// the shared fetch client. Nil (the test harness default) disables
// the registration and no researcher headers fire.
type TargetHeaders interface {
	Add(apex string, headers []fetch.Header, allowed func(host string) bool)
	Remove(apex string)
}

// storedScopeMatcher rebuilds the accepted scope matcher from the
// target's stored scope rows. The count is the number of stored
// entries so callers can distinguish a resumed scope from the apex
// default.
func storedScopeMatcher(ctx context.Context, db *store.DB, apex string) (scope.Matcher, int, error) {
	stored, err := db.ListScope(ctx, "", stagekit.MaxListRows)
	if err != nil {
		return scope.Matcher{}, 0, err
	}
	if len(stored) == 0 {
		matcher, err := scope.Parse(nil, nil, apex)
		return matcher, 0, err
	}
	includes := make([]string, 0, len(stored))
	excludes := make([]string, 0, len(stored))
	for _, row := range stored {
		if row.Mode == string(scope.ModeExclude) {
			excludes = append(excludes, row.Entry)
			continue
		}
		includes = append(includes, row.Entry)
	}
	matcher, err := scope.Parse(includes, excludes, apex)
	if err != nil {
		return scope.Matcher{}, 0, fmt.Errorf("stored scope: %w", err)
	}
	return matcher, len(stored), nil
}

// acceptedScopeMatcher builds the matcher the run will use: explicit
// scope input wins, otherwise stored rows, otherwise the apex default.
func acceptedScopeMatcher(
	ctx context.Context, db *store.DB, domain Domain, scopeIncludes, scopeExclude []string,
) (scope.Matcher, error) {
	apex, err := scope.ApexDomain(string(domain))
	if err != nil {
		return scope.Matcher{}, fmt.Errorf("apex for %s: %w", domain, err)
	}
	if len(scopeIncludes) > 0 || len(scopeExclude) > 0 {
		return scope.Parse(scopeIncludes, scopeExclude, apex)
	}
	matcher, _, err := storedScopeMatcher(ctx, db, apex)
	return matcher, err
}

// failSpawn closes out a run that died between StartRun and the
// registry insert: the run row already reads running, so without the
// interrupted mark it would stay a phantom until the next restart.
func (m *Manager) failSpawn(ctx context.Context, db *store.DB, runID int64) {
	if err := db.MarkRunInterrupted(context.WithoutCancel(ctx), runID); err != nil {
		m.logger.Error("interrupted mark failed", "run_id", runID, "error", err)
	}
	_ = db.Close()
}

func validateResearcherHeaders(headers []store.ResearcherHeader) error {
	fetchHeaders := make([]fetch.Header, 0, len(headers))
	for _, header := range headers {
		fetchHeaders = append(fetchHeaders, fetch.Header{Name: header.Name, Value: header.Value})
	}
	return fetch.ValidateHeaders(fetchHeaders)
}

// SpawnResult is the authoritative outcome of one Spawn call: newly
// started or an already-active run returned without starting another.
type SpawnResult struct {
	Domain   Domain
	RunID    int64
	Existing bool
}

// Validation failures delegated from the server tool boundary.
var (
	ErrInvalidScope   = errors.New("invalid scope")
	ErrInvalidHeaders = errors.New("invalid headers")
)

// Spawn starts a background run for the domain with the given scope:
// includes restrict the default, excludes carve holes out of whatever
// remains, and an exclusion always wins. A duplicate probe call on an
// active run returns the existing run id, never a second run; it
// ignores new arguments before validating them.
func (m *Manager) Spawn(
	ctx context.Context, runner Runner, input string, scopeIncludes, scopeExclude []string,
	researcherHeaders []store.ResearcherHeader,
) (SpawnResult, error) {
	m.deleteAllMu.Lock()
	defer m.deleteAllMu.Unlock()
	domain, err := NormalizeDomain(input)
	if err != nil {
		return SpawnResult{}, err
	}

	m.mu.Lock()
	if _, active := m.running[domain]; active {
		m.mu.Unlock()
		// Re-read the existing run id from the target DB.
		existing, err := m.latestRunID(domain)
		if err != nil {
			return SpawnResult{}, fmt.Errorf("active run id: %w", err)
		}
		return SpawnResult{Domain: domain, RunID: existing, Existing: true}, nil
	}
	if len(scopeIncludes) > 0 || len(scopeExclude) > 0 {
		apex, apexErr := scope.ApexDomain(string(domain))
		if apexErr != nil {
			m.mu.Unlock()
			return SpawnResult{}, apexErr
		}
		if _, parseErr := scope.Parse(scopeIncludes, scopeExclude, apex); parseErr != nil {
			m.mu.Unlock()
			return SpawnResult{}, fmt.Errorf("%w: %v", ErrInvalidScope, parseErr)
		}
	}
	if err := validateResearcherHeaders(researcherHeaders); err != nil {
		m.mu.Unlock()
		return SpawnResult{}, fmt.Errorf("%w: %v", ErrInvalidHeaders, err)
	}

	db, err := m.store.Open(ctx, string(domain))
	if err != nil {
		m.mu.Unlock()
		return SpawnResult{}, err
	}

	runID, err := db.StartRun(ctx, time.Now())
	if err != nil {
		_ = db.Close()
		m.mu.Unlock()
		return SpawnResult{}, err
	}
	// The scope is run configuration, not stage work: the spawning
	// call persists it so the view layer and every resume read the
	// accepted set, whether or not the runner does anything with it.
	// Spawn validated the entries above, so a parse error here is a
	// bug and fails the spawn loudly.
	if len(scopeIncludes) > 0 || len(scopeExclude) > 0 {
		entries, err := scopeEntriesToStore(scopeIncludes, scopeExclude, string(domain), runID)
		if err != nil {
			m.failSpawn(ctx, db, runID)
			m.mu.Unlock()
			return SpawnResult{}, err
		}
		if err := db.SetScope(ctx, entries, runID); err != nil {
			m.failSpawn(ctx, db, runID)
			m.mu.Unlock()
			return SpawnResult{}, err
		}
	}
	if len(researcherHeaders) > 0 {
		if err := db.SetResearcherHeaders(ctx, researcherHeaders, runID); err != nil {
			m.failSpawn(ctx, db, runID)
			m.mu.Unlock()
			return SpawnResult{}, err
		}
	}
	storedHeaders, err := db.ListAllResearcherHeaders(ctx)
	if err != nil {
		m.failSpawn(ctx, db, runID)
		m.mu.Unlock()
		return SpawnResult{}, err
	}
	fetchHeaders := make([]fetch.Header, 0, len(storedHeaders))
	for _, header := range storedHeaders {
		fetchHeaders = append(fetchHeaders, fetch.Header{Name: header.Name, Value: header.Value})
	}
	if err := fetch.ValidateHeaders(fetchHeaders); err != nil {
		m.failSpawn(ctx, db, runID)
		m.mu.Unlock()
		return SpawnResult{}, fmt.Errorf("stored researcher headers: %w", err)
	}
	scopeMatcher, err := acceptedScopeMatcher(ctx, db, domain, scopeIncludes, scopeExclude)
	if err != nil {
		m.failSpawn(ctx, db, runID)
		m.mu.Unlock()
		return SpawnResult{}, err
	}
	allowedHeadersHost := func(host string) bool {
		if addr, parseErr := netip.ParseAddr(host); parseErr == nil {
			return scopeMatcher.MatchesIP(addr)
		}
		return scopeMatcher.MatchesHost(host)
	}

	runCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	done := make(chan struct{})
	m.running[domain] = &runHandle{cancel: cancel, done: done, runID: runID}
	m.mu.Unlock()

	go func() {
		defer cancel()
		defer close(done)
		// Detached from cancellation: the mark and close steps must
		// run even when the run context was cancelled.
		markCtx := context.WithoutCancel(ctx)
		select {
		case m.sem <- struct{}{}:
			defer func() { <-m.sem }()
		case <-runCtx.Done():
			// Canceled while queued: nothing ran, so stop-and-keep is
			// just the registry cleanup and the database close.
			if err := db.MarkRunInterrupted(markCtx, runID); err != nil {
				m.logger.Error("interrupted mark failed", "domain", string(domain), "run_id", runID, "error", err)
			}
			_ = db.Close()
			m.mu.Lock()
			delete(m.running, domain)
			m.mu.Unlock()
			return
		}

		m.logger.Info("run started", "domain", string(domain), "run_id", runID)
		// The apex registers for the run's lifetime so the shared
		// client's header provider carries researcher headers only on
		// hosts inside this target's accepted scope. The removal runs
		// before the registry delete so a replacement spawn cannot lose
		// its registration to the departed run.
		if m.TargetHeaders != nil && len(fetchHeaders) > 0 {
			m.TargetHeaders.Add(string(domain), fetchHeaders, allowedHeadersHost)
		}
		err := runner.Run(runCtx, db, domain, runID, scopeIncludes, scopeExclude, Progress{
			Store: db, RunID: runID, Domain: string(domain),
			Scope: db.NewLogScopeResolver(string(domain)), Logger: m.logger,
		})
		if err != nil {
			if runCtx.Err() != nil {
				m.logger.Info("run cancelled", "domain", string(domain), "run_id", runID)
			} else {
				m.logger.Error("run failed", "domain", string(domain), "run_id", runID, "error", err)
			}
			// Cancel means stop-and-keep: a cancelled or failed run is
			// interrupted, not running, so list_targets stops showing a
			// dead run as live and the next probe call can resume it.
			if markErr := db.MarkRunInterrupted(markCtx, runID); markErr != nil {
				m.logger.Error("interrupted mark failed", "domain", string(domain), "run_id", runID, "error", markErr)
			}
		}
		if m.TargetHeaders != nil && len(fetchHeaders) > 0 {
			m.TargetHeaders.Remove(string(domain))
		}
		_ = db.Close()

		m.mu.Lock()
		delete(m.running, domain)
		m.mu.Unlock()
	}()
	return SpawnResult{Domain: domain, RunID: runID}, nil
}

// DeleteAll cancels every active run, then deletes every stored target
// while holding the spawn barrier: no concurrent Spawn can create a
// target between the snapshot and the deletes.
func (m *Manager) DeleteAll() ([]string, error) {
	m.deleteAllMu.Lock()
	defer m.deleteAllMu.Unlock()
	domains, err := m.store.List()
	if err != nil {
		return nil, err
	}
	m.CancelAll()
	for _, domain := range domains {
		if err := m.DeleteTarget(domain); err != nil {
			return domains, err
		}
	}
	return domains, nil
}

// Cancel stops an active run; partial data is kept (cancel means
// stop-and-keep). A run queued behind a full semaphore is cancelled
// before it starts, so Cancel returns as soon as the registry reflects
// it; a started run's Cancel waits for the run to exit. The registry
// re-check after done closes: the waited-on handle may belong to a run
// that finished and was replaced by a new spawn for the same domain,
// and the caller's intent is to stop whatever is running now.
func (m *Manager) Cancel(domain Domain) bool {
	for {
		m.mu.Lock()
		handle, active := m.running[domain]
		m.mu.Unlock()
		if !active {
			return false
		}
		handle.cancel()
		<-handle.done
		m.mu.Lock()
		current, stillRunning := m.running[domain]
		m.mu.Unlock()
		if !stillRunning || current == handle {
			return true
		}
	}
}

// IsActive reports whether a run is currently running.
func (m *Manager) IsActive(domain Domain) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, active := m.running[domain]
	return active
}

// activeRunID reports the run id currently registered for the domain,
// ok false when nothing is running.
func (m *Manager) activeRunID(domain Domain) (int64, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	handle, active := m.running[domain]
	if !active {
		return 0, false
	}
	return handle.runID, true
}

// CancelAll stops every active run (used by clear-all).
func (m *Manager) CancelAll() {
	m.mu.Lock()
	domains := make([]Domain, 0, len(m.running))
	for domain := range m.running {
		domains = append(domains, domain)
	}
	m.mu.Unlock()
	for _, domain := range domains {
		m.Cancel(domain)
	}
}

// DeleteTarget cancels any active run then deletes the DB in one
// call: clear_targets never deletes under a live writer.
func (m *Manager) DeleteTarget(input string) error {
	domain, err := NormalizeDomain(input)
	if err != nil {
		return err
	}
	m.Cancel(domain)
	// The registry check happens under the same lock Spawn takes when
	// opening and starting a run, so a spawn landing between Cancel
	// and the delete cannot put a live writer behind a vanished file.
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, active := m.running[domain]; active {
		return fmt.Errorf("run still active for %s", domain)
	}
	return m.store.Delete(string(domain))
}

// Recover marks running runs interrupted at startup (restart
// recovery): the process died mid-run, so its state is interrupted, and
// resume skips completed hosts.
func (m *Manager) Recover() error {
	domains, err := m.store.List()
	if err != nil {
		return err
	}
	for _, domain := range domains {
		db, err := m.store.Open(context.Background(), domain)
		if err != nil {
			m.logger.Warn("recovery open failed", "domain", domain, "error", err)
			continue
		}
		running, err := db.RunningRuns(context.Background())
		if err != nil {
			_ = db.Close()
			m.logger.Warn("recovery read failed", "domain", domain, "error", err)
			continue
		}
		for _, run := range running {
			if err := db.MarkRunInterrupted(context.Background(), run.ID); err != nil {
				m.logger.Error("recovery mark failed", "domain", domain, "run_id", run.ID, "error", err)
			}
		}
		_ = db.Close()
	}
	return nil
}

// ErrNoRuns marks a target whose database opened cleanly but carries
// no run rows: a clean refusal, distinct from a transport failure on
// a missing or corrupt database.
var ErrNoRuns = errors.New("no runs")

// StatusOf reads the latest run row for the domain. The error wraps
// ErrNoRuns when the target simply has no runs; anything else is a
// transport failure the caller reports as failed, not refused.
func (m *Manager) StatusOf(domain Domain) (Status, error) {
	exists, err := m.store.Exists(string(domain))
	if err != nil {
		return Status{}, fmt.Errorf("checking %s: %w", domain, err)
	}
	if !exists {
		return Status{}, fmt.Errorf("no runs for %s: %w", domain, ErrNoRuns)
	}
	db, err := m.store.OpenReadOnly(context.Background(), string(domain))
	if err != nil {
		return Status{}, fmt.Errorf("opening %s: %w", domain, err)
	}
	defer func() { _ = db.Close() }()
	run, err := db.LatestRun(context.Background())
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Status{}, fmt.Errorf("no runs for %s: %w", domain, ErrNoRuns)
		}
		return Status{}, fmt.Errorf("reading %s runs: %w", domain, err)
	}
	status := Status{
		Domain:    string(domain),
		RunID:     run.ID,
		State:     run.State,
		Stage:     run.Stage,
		Done:      run.Done,
		Total:     run.Total,
		StartedAt: run.StartedAt,
	}
	if activeID, active := m.activeRunID(domain); active && activeID == run.ID {
		// Only the registered run's own row reads as running; a
		// just-cancelled run's lingering registry entry must not
		// paint a completed replacement row as live.
		status.State = "running"
	}
	return status, nil
}

func (m *Manager) latestRunID(domain Domain) (int64, error) {
	db, err := m.store.Open(context.Background(), string(domain))
	if err != nil {
		return 0, err
	}
	defer func() { _ = db.Close() }()
	run, err := db.LatestRun(context.Background())
	if err != nil {
		return 0, err
	}
	return run.ID, nil
}
