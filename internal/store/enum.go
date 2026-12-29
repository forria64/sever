package store

import "context"

// EnumPath is one wordlist enumeration hit: a candidate path whose
// answer differed from its host's calibrated baseline.
type EnumPath struct {
	Hostname       string
	Path           string
	URL            string
	Kind           string
	StatusCode     int
	ContentType    string
	BodyBytes      int
	RedirectTo     string
	BaselineStatus int
}

// UpsertEnumPath writes one enumeration hit row. first_run_id is set
// on insert only.
func (d *DB) UpsertEnumPath(ctx context.Context, row EnumPath, runID int64) error {
	_, err := d.db.ExecContext(ctx,
		`INSERT INTO enum_paths (hostname, path, url, kind, status_code,
		                         content_type, body_bytes, redirect_to,
		                         baseline_status, first_run_id, last_changed_run_id)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT (hostname, path) DO UPDATE SET
		   url = excluded.url, kind = excluded.kind,
		   status_code = excluded.status_code,
		   content_type = excluded.content_type,
		   body_bytes = excluded.body_bytes,
		   redirect_to = excluded.redirect_to,
		   baseline_status = excluded.baseline_status,
		   last_changed_run_id = CASE WHEN enum_paths.url IS NOT excluded.url
		     OR enum_paths.kind IS NOT excluded.kind
		     OR enum_paths.status_code IS NOT excluded.status_code
		     OR enum_paths.content_type IS NOT excluded.content_type
		     OR enum_paths.body_bytes IS NOT excluded.body_bytes
		     OR enum_paths.redirect_to IS NOT excluded.redirect_to
		     OR enum_paths.baseline_status IS NOT excluded.baseline_status
		     THEN excluded.last_changed_run_id ELSE enum_paths.last_changed_run_id END`,
		row.Hostname, row.Path, row.URL, row.Kind, row.StatusCode,
		row.ContentType, row.BodyBytes, row.RedirectTo, row.BaselineStatus, runID, runID)
	return wrap("upsert enum path", err)
}

// ListEnumPaths returns enumeration hit rows, query filtering on
// hostname or URL.
func (d *DB) ListEnumPaths(ctx context.Context, query string, limit int) ([]EnumPath, error) {
	sqlQuery := `SELECT hostname, path, url, kind, status_code, content_type,
	                    body_bytes, redirect_to, baseline_status FROM enum_paths`
	args := []any{}
	if query != "" {
		sqlQuery += ` WHERE hostname LIKE ? ESCAPE '\' OR url LIKE ? ESCAPE '\'`
		args = append(args, "%"+escapeLike(query)+"%", "%"+escapeLike(query)+"%")
	}
	sqlQuery += ` ORDER BY hostname, path LIMIT ?`
	args = append(args, limit)
	rows, err := d.db.QueryContext(ctx, sqlQuery, args...)
	if err != nil {
		return nil, wrap("list enum paths", err)
	}
	defer rows.Close()
	var out []EnumPath
	for rows.Next() {
		var row EnumPath
		if err := rows.Scan(&row.Hostname, &row.Path, &row.URL, &row.Kind,
			&row.StatusCode, &row.ContentType, &row.BodyBytes,
			&row.RedirectTo, &row.BaselineStatus); err != nil {
			return nil, wrap("scan enum path", err)
		}
		out = append(out, row)
	}
	return out, wrap("iterate enum paths", rows.Err())
}
