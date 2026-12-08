package store

import (
	"context"
)

// CatchAll is one row of catch_all: the content baseline one zone
// carried in one run. HasBaseline separates a computed fingerprint
// from a no-baseline verdict; the reason a baseline failed to form
// lives in the run log, not here.
type CatchAll struct {
	RunID        int64
	Zone         string
	HasBaseline  bool
	Status       int
	Length       int
	Words        int
	Lines        int
	NormLength   int
	ProbesTotal  int
	ProbesWall   int
	ProbesMatch  int
	MatchedHosts int
	// Representative is the one matched host left fully crawlable so
	// the wildcard app enters the normal inventory. Empty when no
	// host matched.
	Representative string
}

// UpsertCatchAll records one zone's baseline. The (run_id, zone) key
// makes rewrites idempotent: a resumed run replaces its own rows
// instead of duplicating them.
func (d *DB) UpsertCatchAll(ctx context.Context, row CatchAll) error {
	baselineFlag := 0
	if row.HasBaseline {
		baselineFlag = 1
	}
	_, err := d.db.ExecContext(ctx,
		`INSERT INTO catch_all (run_id, zone, has_baseline, baseline_status,
		   baseline_length, baseline_words, baseline_lines, baseline_norm,
		   probes_total, probes_wall, probes_matched, matched_hosts, representative)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(run_id, zone) DO UPDATE SET
		   has_baseline    = excluded.has_baseline,
		   baseline_status = excluded.baseline_status,
		   baseline_length = excluded.baseline_length,
		   baseline_words  = excluded.baseline_words,
		   baseline_lines  = excluded.baseline_lines,
		   baseline_norm   = excluded.baseline_norm,
		   probes_total    = excluded.probes_total,
		   probes_wall     = excluded.probes_wall,
		   probes_matched  = excluded.probes_matched,
		   matched_hosts   = excluded.matched_hosts,
		   representative  = excluded.representative`,
		row.RunID, row.Zone, baselineFlag, row.Status, row.Length,
		row.Words, row.Lines, row.NormLength, row.ProbesTotal,
		row.ProbesWall, row.ProbesMatch, row.MatchedHosts, row.Representative)
	return wrap("upsert catch_all", err)
}

// ListCatchAll returns one run's zone rows in zone order, optionally
// filtered by zone substring. Section reads take the latest run only,
// so zones baselined in older runs never surface.
func (d *DB) ListCatchAll(ctx context.Context, runID int64, query string, limit int) ([]CatchAll, error) {
	sqlQuery := `SELECT run_id, zone, has_baseline, baseline_status,
	                baseline_length, baseline_words, baseline_lines,
	                baseline_norm, probes_total, probes_wall,
	                probes_matched, matched_hosts, representative
	         FROM catch_all WHERE run_id = ?`
	args := []any{runID}
	if query != "" {
		sqlQuery += ` AND zone LIKE ? ESCAPE '\'`
		args = append(args, "%"+escapeLike(query)+"%")
	}
	sqlQuery += ` ORDER BY zone LIMIT ?`
	args = append(args, limit)

	rows, err := d.db.QueryContext(ctx, sqlQuery, args...)
	if err != nil {
		return nil, wrap("list catch_all", err)
	}
	defer rows.Close()

	var out []CatchAll
	for rows.Next() {
		var row CatchAll
		var baselineFlag int
		if err := rows.Scan(&row.RunID, &row.Zone, &baselineFlag,
			&row.Status, &row.Length, &row.Words, &row.Lines,
			&row.NormLength, &row.ProbesTotal, &row.ProbesWall,
			&row.ProbesMatch, &row.MatchedHosts, &row.Representative); err != nil {
			return nil, wrap("scan catch_all", err)
		}
		row.HasBaseline = baselineFlag == 1
		out = append(out, row)
	}
	return out, wrap("iterate catch_all", rows.Err())
}
