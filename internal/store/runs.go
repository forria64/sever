package store

import (
	"context"
	"database/sql"
	"time"
)

// run states for the runs table.
const (
	RunStateRunning     = "running"
	RunStateInterrupted = "interrupted"
	RunStateCompleted   = "completed"
)

// StartRun inserts a running run row and returns its id.
func (d *DB) StartRun(ctx context.Context, startedAt time.Time) (int64, error) {
	result, err := d.db.ExecContext(ctx,
		`INSERT INTO runs (started_at, state, stage, hosts_done, hosts_total, urls_done, urls_total)
		 VALUES (?, 'running', 'scout', 0, 0, 0, 0)`,
		startedAt.UTC().Format(time.RFC3339))
	if err != nil {
		return 0, wrap("start run", err)
	}
	return result.LastInsertId()
}

// MarkRunInterrupted transitions a running run to interrupted. Startup
// recovery uses it for runs the process died inside; the manager uses
// it for runs that exit cancelled or failed - both are stop-and-keep
// states the next probe call can resume.
func (d *DB) MarkRunInterrupted(ctx context.Context, runID int64) error {
	_, err := d.db.ExecContext(ctx,
		`UPDATE runs SET state = ? WHERE run_id = ? AND state = ?`,
		RunStateInterrupted, runID, RunStateRunning)
	return wrap("mark run interrupted", err)
}

// CompleteRun marks a run completed and stamps its finish time. The
// stage and progress counters clear with it: the run is done, so the
// row reads "completed" rather than frozen mid-stage.
func (d *DB) CompleteRun(ctx context.Context, runID int64, finishedAt time.Time) error {
	_, err := d.db.ExecContext(ctx,
		`UPDATE runs SET state = ?, finished_at = ?, stage = '',
	                hosts_done = 0, hosts_total = 0, urls_done = 0, urls_total = 0,
	                pages_done = 0, pages_total = 0
		 WHERE run_id = ?`,
		RunStateCompleted, finishedAt.UTC().Format(time.RFC3339), runID)
	return wrap("complete run", err)
}

// SetRunStageName advances only the stage label, keeping the counter
// pairs. Stages whose progress lives in foreign slots (the cve pass
// reuses the host slots for product counts) start with a label change
// so the previous stage's counters stay visible until the first
// callback.
func (d *DB) SetRunStageName(ctx context.Context, runID int64, stage string) error {
	_, err := d.db.ExecContext(ctx,
		`UPDATE runs SET stage = ? WHERE run_id = ?`, stage, runID)
	return wrap("set run stage name", err)
}

// SetRunStage records the current stage and progress counters. The
// pairs are semantically fixed: hosts_* for host work, urls_* for URL
// work (archive discovery in scout, pulse checks in surface),
// pages_* for crawled pages (total stays 0: a crawl page total is
// unknowable in advance).
func (d *DB) SetRunStage(ctx context.Context, runID int64, stage string,
	hostsDone, hostsTotal, urlsDone, urlsTotal int,
) error {
	_, err := d.db.ExecContext(ctx,
		`UPDATE runs SET stage = ?, hosts_done = ?, hosts_total = ?,
	                urls_done = ?, urls_total = ? WHERE run_id = ?`,
		stage, hostsDone, hostsTotal, urlsDone, urlsTotal, runID)
	return wrap("set run stage", err)
}

// SetRunPages updates the crawled-page counters without touching the
// stage or the other counter pairs.
func (d *DB) SetRunPages(ctx context.Context, runID int64, pagesDone, pagesTotal int) error {
	_, err := d.db.ExecContext(ctx,
		`UPDATE runs SET pages_done = ?, pages_total = ? WHERE run_id = ?`,
		pagesDone, pagesTotal, runID)
	return wrap("set run pages", err)
}

// LatestRun returns the most recent run row, or sql.ErrNoRows.
func (d *DB) LatestRun(ctx context.Context) (Run, error) {
	return scanRunRow(d.db.QueryRowContext(ctx,
		`SELECT run_id, started_at, finished_at, state, stage,
		        hosts_done, hosts_total, urls_done, urls_total,
		        pages_done, pages_total
		 FROM runs ORDER BY run_id DESC LIMIT 1`))
}

// RunByID returns one run row.
func (d *DB) RunByID(ctx context.Context, runID int64) (Run, error) {
	return scanRunRow(d.db.QueryRowContext(ctx,
		`SELECT run_id, started_at, finished_at, state, stage,
		        hosts_done, hosts_total, urls_done, urls_total,
		        pages_done, pages_total
		 FROM runs WHERE run_id = ?`, runID))
}

// ListRuns returns run rows, newest first.
func (d *DB) ListRuns(ctx context.Context, limit int) ([]Run, error) {
	rows, err := d.db.QueryContext(ctx,
		`SELECT run_id, started_at, finished_at, state, stage,
		        hosts_done, hosts_total, urls_done, urls_total,
		        pages_done, pages_total
		 FROM runs ORDER BY run_id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, wrap("list runs", err)
	}
	defer rows.Close()

	var runs []Run
	for rows.Next() {
		run, err := scanRunRow(rows)
		if err != nil {
			return nil, err
		}
		runs = append(runs, run)
	}
	return runs, rows.Err()
}

// RunningRuns lists runs still marked running (used for restart
// recovery).
func (d *DB) RunningRuns(ctx context.Context) ([]Run, error) {
	rows, err := d.db.QueryContext(ctx,
		`SELECT run_id, started_at, finished_at, state, stage,
		        hosts_done, hosts_total, urls_done, urls_total,
		        pages_done, pages_total
		 FROM runs WHERE state = ? ORDER BY run_id DESC`, RunStateRunning)
	if err != nil {
		return nil, wrap("list running runs", err)
	}
	defer rows.Close()

	var runs []Run
	for rows.Next() {
		run, err := scanRunRow(rows)
		if err != nil {
			return nil, err
		}
		runs = append(runs, run)
	}
	return runs, rows.Err()
}

// Run is one row of the runs table.
type Run struct {
	ID         int64
	StartedAt  string
	FinishedAt sql.NullString
	State      string
	Stage      string
	HostsDone  int
	HostsTotal int
	URLsDone   int
	URLsTotal  int
	PagesDone  int
	PagesTotal int
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanRunRow(row rowScanner) (Run, error) {
	var run Run
	err := row.Scan(
		&run.ID, &run.StartedAt, &run.FinishedAt, &run.State, &run.Stage,
		&run.HostsDone, &run.HostsTotal, &run.URLsDone, &run.URLsTotal,
		&run.PagesDone, &run.PagesTotal)
	if err != nil {
		return Run{}, wrap("scan run", err)
	}
	return run, nil
}
