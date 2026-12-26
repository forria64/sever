package store

import (
	"context"
)

// ResearcherHeader is one per-target identification header.
type ResearcherHeader struct {
	Name     string
	Value    string
	SetRunID int64
}

// SetResearcherHeaders replaces the target's researcher headers in one
// transaction. The supplied run id becomes each row's provenance.
func (d *DB) SetResearcherHeaders(ctx context.Context, headers []ResearcherHeader, runID int64) error {
	tx, err := d.db.BeginTx(ctx, nil)
	if err != nil {
		return wrap("begin researcher header replace", err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `DELETE FROM researcher_headers`); err != nil {
		return wrap("clear researcher headers", err)
	}
	for _, header := range headers {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO researcher_headers (name, value, set_run_id) VALUES (?, ?, ?)`,
			header.Name, header.Value, runID); err != nil {
			return wrap("insert researcher header", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return wrap("commit researcher headers", err)
	}
	return nil
}

// ListResearcherHeaders returns stored headers ordered by name, with an
// optional substring filter and row limit for view surfaces.
func (d *DB) ListResearcherHeaders(ctx context.Context, query string, limit int) ([]ResearcherHeader, error) {
	return d.listResearcherHeaders(ctx,
		`SELECT name, value, set_run_id FROM researcher_headers
		 WHERE name LIKE ? ESCAPE '\' OR value LIKE ? ESCAPE '\'
		 ORDER BY lower(name) LIMIT ?`,
		"%"+escapeLike(query)+"%", "%"+escapeLike(query)+"%", limit)
}

// ListAllResearcherHeaders returns every stored header without a view
// cap, for registering the live target header set at run start.
func (d *DB) ListAllResearcherHeaders(ctx context.Context) ([]ResearcherHeader, error) {
	return d.listResearcherHeaders(ctx,
		`SELECT name, value, set_run_id FROM researcher_headers ORDER BY lower(name)`)
}

func (d *DB) listResearcherHeaders(ctx context.Context, query string, args ...any) ([]ResearcherHeader, error) {
	rows, err := d.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, wrap("list researcher headers", err)
	}
	defer rows.Close()
	out := make([]ResearcherHeader, 0)
	for rows.Next() {
		var row ResearcherHeader
		if err := rows.Scan(&row.Name, &row.Value, &row.SetRunID); err != nil {
			return nil, wrap("scan researcher header", err)
		}
		out = append(out, row)
	}
	return out, wrap("iterate researcher headers", rows.Err())
}
