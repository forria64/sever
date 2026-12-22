package store

import (
	"context"
	"strings"
)

// DeltaRow is one entry of a run's delta: what appeared or changed
// during that run, merged across the provenance-stamped tables.
type DeltaRow struct {
	Kind   string
	Key    string
	Detail string
}

// ListDelta returns the rows stamped for runID. kind narrows to one
// kind and is a plain filter, not an enum: an unknown value simply
// matches nothing. query is a substring filter on the row key. Rows
// written before stamping existed carry 0 and are never reported.
func (d *DB) ListDelta(ctx context.Context, runID int64, kind, query string, limit int) ([]DeltaRow, error) {
	branches := []struct {
		name      string
		sql       string
		keyColumn string
		stampArgs int
	}{
		{"subdomain",
			`SELECT 'subdomain' AS kind, hostname AS key, gate_class AS detail
			 FROM subdomains WHERE first_run_id = ?`,
			"hostname", 1},
		{"live",
			`SELECT 'live' AS kind, hostname AS key, gate_class AS detail
			 FROM subdomains WHERE live_run_id = ?`,
			"hostname", 1},
		{"page_new",
			`SELECT 'page_new' AS kind, url AS key,
			        printf('%d %s', status_code, title) AS detail
			 FROM pages WHERE first_run_id = ?`,
			"url", 1},
		{"page_changed",
			`SELECT 'page_changed' AS kind, url AS key,
			        printf('%d %s', status_code, title) AS detail
			 FROM pages WHERE last_changed_run_id = ? AND first_run_id <> ?`,
			"url", 2},
		{"bundle_new",
			`SELECT 'bundle_new' AS kind, url AS key,
			        printf('%d %s', status_code, bundler) AS detail
			 FROM js_bundles WHERE first_run_id = ?`,
			"url", 1},
		{"bundle_changed",
			`SELECT 'bundle_changed' AS kind, url AS key,
			        printf('%d %s', status_code, bundler) AS detail
			 FROM js_bundles WHERE last_changed_run_id = ? AND first_run_id <> ?`,
			"url", 2},
		{"secret",
			`SELECT 'secret' AS kind, bundle_url AS key,
			        label || ': ' || preview AS detail
			 FROM js_secrets WHERE first_run_id = ?`,
			"bundle_url", 1},
		{"endpoint",
			`SELECT 'endpoint' AS kind, endpoint AS key, bundle_url AS detail
			 FROM js_endpoints WHERE first_run_id = ?`,
			"endpoint", 1},
		{"takeover_new",
			`SELECT 'takeover_new' AS kind, hostname AS key,
			        printf('%s %s', viability,
			               CASE WHEN confirmed = 1 THEN 'confirmed'
			                    ELSE 'unconfirmed' END) AS detail
			 FROM takeover WHERE first_run_id = ?`,
			"hostname", 1},
		{"takeover_changed",
			`SELECT 'takeover_changed' AS kind, hostname AS key,
			        printf('%s %s', viability,
			               CASE WHEN confirmed = 1 THEN 'confirmed'
			                    ELSE 'unconfirmed' END) AS detail
			 FROM takeover WHERE last_changed_run_id = ? AND first_run_id <> ?`,
			"hostname", 2},
		{"pulse_new",
			`SELECT 'pulse_new' AS kind, url AS key, classification AS detail
			 FROM pulse_results WHERE first_checked_run_id = ?`,
			"url", 1},
		{"pulse_changed",
			`SELECT 'pulse_changed' AS kind, url AS key, classification AS detail
			 FROM pulse_results WHERE checked_run_id = ? AND first_checked_run_id <> ?
			                      AND previous_classification <> ''
			                      AND previous_classification <> classification`,
			"url", 2},
		{"spec_new",
			`SELECT 'spec_new' AS kind, url AS key, specs.kind || ' ' || title AS detail
			 FROM specs WHERE first_run_id = ?`,
			"url", 1},
		{"param_new",
			`SELECT 'param_new' AS kind, name || ' ' || location AS key,
			        source_url AS detail
			 FROM params WHERE first_run_id = ?`,
			"name", 1},
		{"id_shape_new",
			`SELECT 'id_shape_new' AS kind, shape || ' ' || prefix AS key,
			        source_url AS detail
			 FROM id_shapes WHERE first_run_id = ?`,
			"shape", 1},
		{"tag_new",
			`SELECT 'tag_new' AS kind, hostname AS key, tag || ' ' || source AS detail
			 FROM host_tags WHERE first_run_id = ?`,
			"hostname", 1},
		{"auth_header_new",
			`SELECT 'auth_header_new' AS kind, name AS key, bundle_url AS detail
			 FROM auth_headers WHERE first_run_id = ?`,
			"name", 1},
		{"sink_new",
			`SELECT 'sink_new' AS kind, name AS key, receiver || ' ' || preview AS detail
			 FROM sinks WHERE first_run_id = ?`,
			"name", 1},
		{"cat_new",
			`SELECT 'cat_new' AS kind, name AS key, url AS detail
			 FROM cats WHERE first_run_id = ?`,
			"name", 1},
		{"enum_path_new",
			`SELECT 'enum_path_new' AS kind, url AS key,
			        printf('%d %s', status_code, kind) AS detail
			 FROM enum_paths WHERE first_run_id = ?`,
			"url", 1},
	}

	var parts []string
	var args []any
	for _, branch := range branches {
		if kind != "" && kind != branch.name {
			continue
		}
		text := branch.sql
		for i := 0; i < branch.stampArgs; i++ {
			args = append(args, runID)
		}
		if query != "" {
			text += ` AND ` + branch.keyColumn + ` LIKE ? ESCAPE '\'`
			args = append(args, "%"+escapeLike(query)+"%")
		}
		parts = append(parts, text)
	}
	if len(parts) == 0 {
		return nil, nil
	}
	merged := strings.Join(parts, " UNION ALL ") + ` ORDER BY kind, key LIMIT ?`
	args = append(args, limit)

	rows, err := d.db.QueryContext(ctx, merged, args...)
	if err != nil {
		return nil, wrap("list delta", err)
	}
	defer rows.Close()

	var out []DeltaRow
	for rows.Next() {
		var row DeltaRow
		if err := rows.Scan(&row.Kind, &row.Key, &row.Detail); err != nil {
			return nil, wrap("scan delta", err)
		}
		out = append(out, row)
	}
	return out, wrap("iterate delta", rows.Err())
}
