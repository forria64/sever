package store

import (
	"context"
)

// ScopeEntry is one accepted scope row: the entry text as the operator
// gave it, its kind (exact, wildcard, cidr), its mode (include,
// exclude), and the run that last set it.
type ScopeEntry struct {
	Entry    string
	Kind     string
	Mode     string
	SetRunID int64
}

// SetScope replaces the target's accepted scope with one transaction:
// a run's scope is a set, so a re-probe with new entries rewrites the
// whole table and the stale rows disappear. An empty entries list
// clears the table, which restores the apex default.
func (d *DB) SetScope(ctx context.Context, entries []ScopeEntry, runID int64) error {
	tx, err := d.db.BeginTx(ctx, nil)
	if err != nil {
		return wrap("set scope", err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM scope`); err != nil {
		return wrap("clear scope", err)
	}
	for _, entry := range entries {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO scope (entry, kind, mode, set_run_id) VALUES (?, ?, ?, ?)`,
			entry.Entry, entry.Kind, entry.Mode, runID); err != nil {
			return wrap("insert scope entry", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return wrap("commit scope", err)
	}
	return nil
}

// ListScope returns the accepted scope rows ordered by entry text.
// The query filters on an entry substring, with LIKE wildcards
// escaped so % and _ match literally; limit caps the rows.
func (d *DB) ListScope(ctx context.Context, query string, limit int) ([]ScopeEntry, error) {
	return d.listScope(ctx,
		`SELECT entry, kind, mode, set_run_id FROM scope
		 WHERE entry LIKE ? ESCAPE '\' ORDER BY entry LIMIT ?`,
		"%"+escapeLike(query)+"%", limit)
}

// ListAllScope returns every accepted scope row without the view
// filter or row cap, for rebuilding the policy matcher.
func (d *DB) ListAllScope(ctx context.Context) ([]ScopeEntry, error) {
	return d.listScope(ctx,
		`SELECT entry, kind, mode, set_run_id FROM scope ORDER BY entry`)
}

func (d *DB) listScope(ctx context.Context, query string, args ...any) ([]ScopeEntry, error) {
	rows, err := d.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, wrap("list scope", err)
	}
	defer rows.Close()

	var out []ScopeEntry
	for rows.Next() {
		var row ScopeEntry
		if err := rows.Scan(&row.Entry, &row.Kind, &row.Mode, &row.SetRunID); err != nil {
			return nil, wrap("scan scope", err)
		}
		out = append(out, row)
	}
	return out, wrap("iterate scope", rows.Err())
}
