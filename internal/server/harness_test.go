package server

import (
	"context"
	"log/slog"
	"os"
	"testing"

	"github.com/forria64/sever/internal/config"
	"github.com/forria64/sever/internal/jobs"
	"github.com/forria64/sever/internal/store"
)

// noopRunner is a no-op runner for the tool harness: the ops table
// exercises the tool layer, not the network stages.
type noopRunner struct{}

func (noopRunner) Run(
	_ context.Context, _ *store.DB, _ jobs.Domain, _ int64,
	_ []string, _ []string, _ jobs.Progress,
) error {
	return nil
}

// blockingRunner keeps a spawned run registered until its context is
// cancelled, so tests that assert an active run do not race the
// runner's exit.
type blockingRunner struct{}

func (blockingRunner) Run(
	ctx context.Context, _ *store.DB, _ jobs.Domain, _ int64,
	_ []string, _ []string, _ jobs.Progress,
) error {
	<-ctx.Done()
	return ctx.Err()
}

// harness wires a full server against a temp store and remembers each
// op's output for the want-key assertions.
type harness struct {
	t            *testing.T
	manager      *jobs.Manager
	st           *store.Store
	cfg          *config.Config
	server       *Server
	lastScout    *scoutOutput
	lastList     []targetRow
	lastStatus   targetStatusOutput
	lastView     map[string]any
	lastLogs     map[string]any
	lastLogEvent map[string]any
	lastClear    map[string]any
	lastOutcome  *ToolOutcome
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	return newHarnessWithRunner(t, noopRunner{})
}

// newHarnessWithRunner wires a full server against a temp store with
// the given background runner and cancels any live run on cleanup.
func newHarnessWithRunner(t *testing.T, runner jobs.Runner) *harness {
	t.Helper()
	cfg, err := config.LoadDefault()
	if err != nil {
		t.Fatalf("default config: %v", err)
	}
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetLogLimits(store.LogLimits{
		MaxEntryBytes:      cfg.Logs.MaxEntryBytes,
		MaxAgentEventChars: cfg.Logs.MaxEventChars,
		MaxRefs:            cfg.Logs.MaxRefs,
		MaxRefBytes:        cfg.Logs.MaxRefBytes,
	}); err != nil {
		t.Fatal(err)
	}
	manager := jobs.NewManager(st, cfg, slog.New(slog.NewTextHandler(os.Stderr, nil)))
	t.Cleanup(manager.CancelAll)
	return &harness{
		t:       t,
		manager: manager,
		st:      st,
		cfg:     cfg,
		server: &Server{
			Manager: manager,
			Store:   st,
			Config:  cfg,
			Logger:  slog.Default(),
			Runner:  runner,
		},
	}
}

// op describes one tool operation: name, inputs, expected shape keys.
type op struct {
	Name              string                  `json:"name"`
	Tool              string                  `json:"tool"`
	Domain            string                  `json:"domain"`
	InScope           []string                `json:"in_scope,omitempty"`
	OutScope          []string                `json:"out_of_scope,omitempty"`
	ResearcherHeaders []researcherHeaderInput `json:"researcher_headers,omitempty"`
	Section           string                  `json:"section,omitempty"`
	Host              string                  `json:"host,omitempty"`
	IP                string                  `json:"ip,omitempty"`
	Query             string                  `json:"query,omitempty"`
	Limit             int                     `json:"limit,omitempty"`
	Level             string                  `json:"level,omitempty"`
	Run               int64                   `json:"run,omitempty"`
	AllRuns           bool                    `json:"all_runs,omitempty"`
	Source            string                  `json:"source,omitempty"`
	Phase             string                  `json:"phase,omitempty"`
	Stage             string                  `json:"stage,omitempty"`
	Scope             string                  `json:"scope,omitempty"`
	Target            string                  `json:"target,omitempty"`
	Since             string                  `json:"since,omitempty"`
	Until             string                  `json:"until,omitempty"`
	Cursor            int64                   `json:"cursor,omitempty"`
	Event             string                  `json:"event,omitempty"`
	Observed          string                  `json:"observed,omitempty"`
	Refs              []store.LogRef          `json:"refs,omitempty"`
	Confirm           bool                    `json:"confirm,omitempty"`
	Want              map[string]any          `json:"want"`
}
