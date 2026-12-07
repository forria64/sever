package store

import (
	"context"
	"fmt"
)

// Source health statuses.
const (
	SourceStatusOK    = "ok"
	SourceStatusEmpty = "empty"
	SourceStatusError = "error"
)

// SourceHealth is one row of source_health: what one discovery source
// contributed in one run, and how it failed if it did.
type SourceHealth struct {
	RunID    int64
	Kind     string
	Source   string
	Reported int
	Status   string
	Error    string
}

// HealthStatus derives the row status from the contribution and the
// error: an errored source is error even when it partially reported,
// a quiet source without an error is genuinely empty.
func HealthStatus(reported int, healthError string) string {
	if healthError != "" {
		return SourceStatusError
	}
	if reported == 0 {
		return SourceStatusEmpty
	}
	return SourceStatusOK
}

// UpsertSourceHealth records one source's per-run health. The
// (run_id, kind, source) key makes rewrites idempotent: a resumed run
// replaces its own rows instead of duplicating them.
func (d *DB) UpsertSourceHealth(ctx context.Context, row SourceHealth) error {
	_, err := d.db.ExecContext(ctx,
		`INSERT INTO source_health (run_id, kind, source, reported, status, error)
		 VALUES (?, ?, ?, ?, ?, ?)
		 ON CONFLICT(run_id, kind, source) DO UPDATE SET
		   reported = excluded.reported,
		   status   = excluded.status,
		   error    = excluded.error`,
		row.RunID, row.Kind, row.Source, row.Reported, row.Status, row.Error)
	return wrap("upsert source health", err)
}

// ListSourceHealth returns one run's source rows in source order,
// optionally filtered by source-name substring.
func (d *DB) ListSourceHealth(ctx context.Context, runID int64, query string, limit int) ([]SourceHealth, error) {
	sqlQuery := `SELECT run_id, kind, source, reported, status, error
	         FROM source_health WHERE run_id = ?`
	args := []any{runID}
	if query != "" {
		sqlQuery += ` AND source LIKE ? ESCAPE '\'`
		args = append(args, "%"+escapeLike(query)+"%")
	}
	sqlQuery += ` ORDER BY kind, source LIMIT ?`
	args = append(args, limit)

	rows, err := d.db.QueryContext(ctx, sqlQuery, args...)
	if err != nil {
		return nil, wrap("list source health", err)
	}
	defer rows.Close()

	var out []SourceHealth
	for rows.Next() {
		var row SourceHealth
		if err := rows.Scan(&row.RunID, &row.Kind, &row.Source,
			&row.Reported, &row.Status, &row.Error); err != nil {
			return nil, wrap("scan source health", err)
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

// CountSourceHealth counts one run's source rows, optionally filtered.
func (d *DB) CountSourceHealth(ctx context.Context, runID int64) (int, error) {
	var count int
	err := d.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM source_health WHERE run_id = ?`, runID).Scan(&count)
	if err != nil {
		return 0, fmt.Errorf("count source health: %w", err)
	}
	return count, nil
}
