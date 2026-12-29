package store

import (
	"context"
	"sort"
	"strings"
)

// DeltaRow is one entry of a run's delta: what appeared or changed
// during that run, merged across the provenance-stamped tables.
type DeltaRow struct {
	Kind   string
	Key    string
	Detail string
}

// DeltaKindCount is one latest-run delta count grouped by kind.
type DeltaKindCount struct {
	Kind  string
	Count int
}

type deltaBranch struct {
	name      string
	sql       string
	keyExpr   string
	stampArgs int
	hostCond  string
	ipCond    string
}

var deltaBranches = []deltaBranch{
	{"subdomain", `SELECT 'subdomain' AS kind, hostname AS key, gate_class AS detail
		 FROM subdomains WHERE first_run_id = ?`, "hostname", 1, "hostname = ?", ""},
	{"live", `SELECT 'live' AS kind, hostname AS key, gate_class AS detail
		 FROM subdomains WHERE live_run_id = ?`, "hostname", 1, "hostname = ?", ""},
	{"url_new", `SELECT 'url_new' AS kind, url AS key, sources AS detail
		 FROM urls WHERE first_run_id = ?`, "url", 1, "hostname = ?", ""},
	{"url_changed", `SELECT 'url_changed' AS kind, url AS key, sources AS detail
		 FROM urls WHERE last_changed_run_id = ? AND first_run_id <> ?`, "url", 2, "hostname = ?", ""},
	{"dns_new", `SELECT 'dns_new' AS kind, owner || ' ' || rtype || ' ' || value AS key,
		        value || ' ttl=' || ttl AS detail
		 FROM dns WHERE first_run_id = ?`, "owner || ' ' || rtype || ' ' || value", 1, "owner = ?", ""},
	{"dns_changed", `SELECT 'dns_changed' AS kind, owner || ' ' || rtype || ' ' || value AS key,
		        value || ' ttl=' || ttl AS detail
		 FROM dns WHERE last_changed_run_id = ? AND first_run_id <> ?`,
		"owner || ' ' || rtype || ' ' || value", 2, "owner = ?", ""},
	{"ip_new", `SELECT 'ip_new' AS kind, ip AS key, asn_name AS detail
		 FROM ip_records WHERE first_run_id = ?`, "ip", 1, "", "ip = ?"},
	{"ip_changed", `SELECT 'ip_changed' AS kind, ip AS key, asn_name AS detail
		 FROM ip_records WHERE last_changed_run_id = ? AND first_run_id <> ?`, "ip", 2, "", "ip = ?"},
	{"host_ip_new", `SELECT 'host_ip_new' AS kind, hostname || ' ' || ip AS key, ip AS detail
		 FROM host_ips WHERE first_run_id = ?`, "hostname || ' ' || ip", 1, "hostname = ?", "ip = ?"},
	{"page_new", `SELECT 'page_new' AS kind, url AS key,
		        printf('%d %s', status_code, title) AS detail
		 FROM pages WHERE first_run_id = ?`, "url", 1, "hostname = ?", ""},
	{"page_changed", `SELECT 'page_changed' AS kind, url AS key,
		        printf('%d %s', status_code, title) AS detail
		 FROM pages WHERE last_changed_run_id = ? AND first_run_id <> ?`, "url", 2, "hostname = ?", ""},
	{"doc_new", `SELECT 'doc_new' AS kind, hostname || ' ' || url AS key, doc_type AS detail
		 FROM docs WHERE first_run_id = ?`, "hostname || ' ' || url", 1, "hostname = ?", ""},
	{"doc_changed", `SELECT 'doc_changed' AS kind, hostname || ' ' || url AS key, doc_type AS detail
		 FROM docs WHERE last_changed_run_id = ? AND first_run_id <> ?`,
		"hostname || ' ' || url", 2, "hostname = ?", ""},
	{"bundle_new", `SELECT 'bundle_new' AS kind, url AS key,
		        printf('%d %s', status_code, bundler) AS detail
		 FROM js_bundles WHERE first_run_id = ?`, "url", 1, "bundle_host = ?", ""},
	{"bundle_changed", `SELECT 'bundle_changed' AS kind, url AS key,
		        printf('%d %s', status_code, bundler) AS detail
		 FROM js_bundles WHERE last_changed_run_id = ? AND first_run_id <> ?`, "url", 2, "bundle_host = ?", ""},
	{"endpoint", `SELECT 'endpoint' AS kind, endpoint || ' ' || bundle_url AS key, bundle_url AS detail
		 FROM js_endpoints WHERE first_run_id = ?`,
		"endpoint || ' ' || bundle_url", 1, "hostname = ?", ""},
	{"endpoint_changed", `SELECT 'endpoint_changed' AS kind, endpoint || ' ' || bundle_url AS key,
		 bundle_url AS detail FROM js_endpoints WHERE last_changed_run_id = ? AND first_run_id <> ?`,
		"endpoint || ' ' || bundle_url", 2, "hostname = ?", ""},
	{"secret", `SELECT 'secret' AS kind, label || ' ' || preview || ' ' || bundle_url AS key,
		        label || ': ' || preview AS detail
		 FROM js_secrets WHERE first_run_id = ?`, "label || ' ' || preview || ' ' || bundle_url", 1, "hostname = ?", ""},
	{"secret_changed", `SELECT 'secret_changed' AS kind, label || ' ' || preview || ' ' || bundle_url AS key,
		        label || ': ' || preview AS detail
		 FROM js_secrets WHERE last_changed_run_id = ? AND first_run_id <> ?`,
		"label || ' ' || preview || ' ' || bundle_url", 2, "hostname = ?", ""},
	{"source_map_new", `SELECT 'source_map_new' AS kind, bundle_url AS key, map_url AS detail
		 FROM js_source_maps WHERE first_run_id = ?`, "bundle_url", 1, "hostname = ?", ""},
	{"source_map_changed", `SELECT 'source_map_changed' AS kind, bundle_url AS key, map_url AS detail
		 FROM js_source_maps WHERE last_changed_run_id = ? AND first_run_id <> ?`, "bundle_url", 2, "hostname = ?", ""},
	{"route_new", `SELECT 'route_new' AS kind, route || ' ' || bundle_url AS key, framework AS detail
		 FROM routes WHERE first_run_id = ?`, "route || ' ' || bundle_url", 1, "hostname = ?", ""},
	{"route_changed", `SELECT 'route_changed' AS kind, route || ' ' || bundle_url AS key, framework AS detail
		 FROM routes WHERE last_changed_run_id = ? AND first_run_id <> ?`,
		"route || ' ' || bundle_url", 2, "hostname = ?", ""},
	{"dep_new", `SELECT 'dep_new' AS kind, package || ' ' || bundle_url AS key, pinned_version AS detail
		 FROM bundle_deps WHERE first_run_id = ?`, "package || ' ' || bundle_url", 1, "hostname = ?", ""},
	{"dep_changed", `SELECT 'dep_changed' AS kind, package || ' ' || bundle_url AS key,
		        pinned_version AS detail
		 FROM bundle_deps WHERE last_changed_run_id = ? AND first_run_id <> ?`,
		"package || ' ' || bundle_url", 2, "hostname = ?", ""},
	{"form_new", `SELECT 'form_new' AS kind, page_url || ' ' || action || ' ' || method AS key,
		        fields AS detail
		 FROM forms WHERE first_run_id = ?`, "page_url || ' ' || action || ' ' || method", 1, "hostname = ?", ""},
	{"form_changed", `SELECT 'form_changed' AS kind, page_url || ' ' || action || ' ' || method AS key,
		        fields AS detail
		 FROM forms WHERE last_changed_run_id = ? AND first_run_id <> ?`,
		"page_url || ' ' || action || ' ' || method", 2, "hostname = ?", ""},
	{"field_new", `SELECT 'field_new' AS kind, name || ' ' || value || ' ' || source_url AS key, value AS detail
		 FROM custom_fields WHERE first_run_id = ?`, "name || ' ' || value || ' ' || source_url", 1, "hostname = ?", ""},
	{"field_changed", `SELECT 'field_changed' AS kind, name || ' ' || value || ' ' || source_url AS key,
		 value AS detail FROM custom_fields WHERE last_changed_run_id = ? AND first_run_id <> ?`,
		"name || ' ' || value || ' ' || source_url", 2, "hostname = ?", ""},
	{"version_new", `SELECT 'version_new' AS kind,
		        product || ' ' || version || ' ' || source || ' ' || source_url AS key,
		        source AS detail
		 FROM tech_versions WHERE first_run_id = ?`,
		"product || ' ' || version || ' ' || source || ' ' || source_url", 1, "hostname = ?", ""},
	{"version_changed", `SELECT 'version_changed' AS kind,
		        product || ' ' || version || ' ' || source || ' ' || source_url AS key, source AS detail
		 FROM tech_versions WHERE last_changed_run_id = ? AND first_run_id <> ?`,
		"product || ' ' || version || ' ' || source || ' ' || source_url", 2, "hostname = ?", ""},
	{"header_new", `SELECT 'header_new' AS kind, url || ' ' || name AS key, value AS detail
		 FROM page_headers WHERE first_run_id = ?`, "url || ' ' || name", 1, "hostname = ?", ""},
	{"header_changed", `SELECT 'header_changed' AS kind, url || ' ' || name AS key, value AS detail
		 FROM page_headers WHERE last_changed_run_id = ? AND first_run_id <> ?`, "url || ' ' || name", 2, "hostname = ?", ""},
	{"cookie_new", `SELECT 'cookie_new' AS kind,
		        url || ' ' || name || ' ' || path || ' ' || domain AS key, domain AS detail
		 FROM page_cookies WHERE first_run_id = ?`,
		"url || ' ' || name || ' ' || path || ' ' || domain", 1, "hostname = ?", ""},
	{"cookie_changed", `SELECT 'cookie_changed' AS kind,
		        url || ' ' || name || ' ' || path || ' ' || domain AS key, domain AS detail
		 FROM page_cookies WHERE last_changed_run_id = ? AND first_run_id <> ?`,
		"url || ' ' || name || ' ' || path || ' ' || domain", 2, "hostname = ?", ""},
	{"takeover_new", `SELECT 'takeover_new' AS kind, hostname AS key,
		        printf('%s %s', viability,
		               CASE WHEN confirmed = 1 THEN 'confirmed'
		                    ELSE 'unconfirmed' END) AS detail
		 FROM takeover WHERE first_run_id = ?`, "hostname", 1, "hostname = ?", ""},
	{"takeover_changed", `SELECT 'takeover_changed' AS kind, hostname AS key,
		        printf('%s %s', viability,
		               CASE WHEN confirmed = 1 THEN 'confirmed'
		                    ELSE 'unconfirmed' END) AS detail
		 FROM takeover WHERE last_changed_run_id = ? AND first_run_id <> ?`, "hostname", 2, "hostname = ?", ""},
	{"pulse_new", `SELECT 'pulse_new' AS kind, url AS key, classification AS detail
		 FROM pulse_results WHERE first_checked_run_id = ?`, "url", 1, "hostname = ?", ""},
	{"pulse_changed", `SELECT 'pulse_changed' AS kind, url AS key, classification AS detail
		 FROM pulse_results WHERE checked_run_id = ? AND first_checked_run_id <> ?
		                      AND previous_classification <> ''
		                      AND previous_classification <> classification`, "url", 2, "hostname = ?", ""},
	{"spec_new", `SELECT 'spec_new' AS kind, url AS key, specs.kind || ' ' || title AS detail
		 FROM specs WHERE first_run_id = ?`, "url", 1, "hostname = ?", ""},
	{"spec_changed", `SELECT 'spec_changed' AS kind, url AS key, specs.kind || ' ' || title AS detail
		 FROM specs WHERE last_changed_run_id = ? AND first_run_id <> ?`, "url", 2, "hostname = ?", ""},
	{"spec_route_new", `SELECT 'spec_route_new' AS kind, spec_url || ' ' || route || ' ' || method AS key,
		        params AS detail
		 FROM spec_routes WHERE first_run_id = ?`, "spec_url || ' ' || route || ' ' || method", 1, "hostname = ?", ""},
	{"spec_route_changed", `SELECT 'spec_route_changed' AS kind,
		        spec_url || ' ' || route || ' ' || method AS key, params AS detail
		 FROM spec_routes WHERE last_changed_run_id = ? AND first_run_id <> ?`,
		"spec_url || ' ' || route || ' ' || method", 2, "hostname = ?", ""},
	{"param_new", `SELECT 'param_new' AS kind, name || ' ' || location || ' ' || source_url AS key,
		        source_url AS detail
		 FROM params WHERE first_run_id = ?`, "name || ' ' || location || ' ' || source_url", 1, "hostname = ?", ""},
	{"param_changed", `SELECT 'param_changed' AS kind, name || ' ' || location || ' ' || source_url AS key,
		        source_url AS detail
		 FROM params WHERE last_changed_run_id = ? AND first_run_id <> ?`,
		"name || ' ' || location || ' ' || source_url", 2, "hostname = ?", ""},
	{"id_shape_new", `SELECT 'id_shape_new' AS kind, shape || ' ' || prefix || ' ' || source_url AS key,
		        source_url AS detail
		 FROM id_shapes WHERE first_run_id = ?`, "shape || ' ' || prefix || ' ' || source_url", 1, "hostname = ?", ""},
	{"id_shape_changed", `SELECT 'id_shape_changed' AS kind, shape || ' ' || prefix || ' ' || source_url AS key,
		        source_url AS detail
		 FROM id_shapes WHERE last_changed_run_id = ? AND first_run_id <> ?`,
		"shape || ' ' || prefix || ' ' || source_url", 2, "hostname = ?", ""},
	{"tag_new", `SELECT 'tag_new' AS kind, hostname || ' ' || tag || ' ' || source AS key, tag || ' ' || source AS detail
		 FROM host_tags WHERE first_run_id = ?`, "hostname || ' ' || tag || ' ' || source", 1, "hostname = ?", ""},
	{"auth_header_new", `SELECT 'auth_header_new' AS kind, name || ' ' || bundle_url AS key, bundle_url AS detail
		 FROM auth_headers WHERE first_run_id = ?`, "name || ' ' || bundle_url", 1, "hostname = ?", ""},
	{"auth_header_changed", `SELECT 'auth_header_changed' AS kind, name || ' ' || bundle_url AS key, bundle_url AS detail
		 FROM auth_headers WHERE last_changed_run_id = ? AND first_run_id <> ?`,
		"name || ' ' || bundle_url", 2, "hostname = ?", ""},
	{"sink_new", `SELECT 'sink_new' AS kind, hostname || ' ' || bundle_url || ' ' || name || ' ' || offset AS key,
		        receiver || ' ' || preview AS detail
		 FROM sinks WHERE first_run_id = ?`,
		"hostname || ' ' || bundle_url || ' ' || name || ' ' || offset", 1, "hostname = ?", ""},
	{"sink_changed", `SELECT 'sink_changed' AS kind, hostname || ' ' || bundle_url || ' ' || name || ' ' || offset AS key,
		        receiver || ' ' || preview AS detail
		 FROM sinks WHERE last_changed_run_id = ? AND first_run_id <> ?`,
		"hostname || ' ' || bundle_url || ' ' || name || ' ' || offset", 2, "hostname = ?", ""},
	{"cat_new", `SELECT 'cat_new' AS kind, name || ' ' || url AS key, url AS detail
		 FROM cats WHERE first_run_id = ?`, "name || ' ' || url", 1, "hostname = ?", ""},
	{"cat_changed", `SELECT 'cat_changed' AS kind, name || ' ' || url AS key,
		        printf('%d %s', count, url) AS detail
		 FROM cats WHERE last_changed_run_id = ? AND first_run_id <> ?`, "name || ' ' || url", 2, "hostname = ?", ""},
	{"enum_path_new", `SELECT 'enum_path_new' AS kind, url AS key,
		        printf('%d %s', status_code, kind) AS detail
		 FROM enum_paths WHERE first_run_id = ?`, "url", 1, "hostname = ?", ""},
	{"enum_path_changed", `SELECT 'enum_path_changed' AS kind, url AS key,
		        printf('%d %s', status_code, kind) AS detail
		 FROM enum_paths WHERE last_changed_run_id = ? AND first_run_id <> ?`,
		"url", 2, "hostname = ?", ""},
	{"port_new", `SELECT 'port_new' AS kind, ip || ' ' || port || ' ' || proto AS key,
		        service AS detail
		 FROM ports WHERE first_run_id = ?`, "ip || ' ' || port || ' ' || proto", 1, "", "ip = ?"},
	{"port_changed", `SELECT 'port_changed' AS kind, ip || ' ' || port || ' ' || proto AS key,
		        service AS detail
		 FROM ports WHERE last_changed_run_id = ? AND first_run_id <> ?`,
		"ip || ' ' || port || ' ' || proto", 2, "", "ip = ?"},
	{"crawl_health_new", `SELECT 'crawl_health_new' AS kind, ip AS key, outcome AS detail
		 FROM crawl_health WHERE run_id = ? AND previous_outcome = ''`, "ip", 1, "", "ip = ?"},
	{"crawl_health_changed", `SELECT 'crawl_health_changed' AS kind, ip AS key, outcome AS detail
		 FROM crawl_health WHERE run_id = ? AND previous_outcome <> '' AND previous_outcome <> outcome`,
		"ip", 1, "", "ip = ?"},
	{"cve_origin_new", `SELECT 'cve_origin_new' AS kind,
		        origin_kind || ' ' || origin_key || ' ' || cve_id || ' ' || product || ' ' ||
		        version || ' ' || source AS key,
		        origin_kind || ' ' || version AS detail
		 FROM cve_origins WHERE first_run_id = ?`,
		"origin_kind || ' ' || origin_key || ' ' || cve_id || ' ' || product || ' ' || version || ' ' || source", 1,
		"origin_kind = 'host' AND origin_key = ?", "origin_kind = 'ip' AND origin_key = ?"},
	{"cve_origin_changed", `SELECT 'cve_origin_changed' AS kind,
		        origin_kind || ' ' || origin_key || ' ' || cve_id || ' ' || product || ' ' ||
		        version || ' ' || source AS key,
		        origin_kind || ' ' || version AS detail
		 FROM cve_origins WHERE last_changed_run_id = ? AND first_run_id <> ?`,
		"origin_kind || ' ' || origin_key || ' ' || cve_id || ' ' || product || ' ' || version || ' ' || source", 2,
		"origin_kind = 'host' AND origin_key = ?", "origin_kind = 'ip' AND origin_key = ?"},
	{"cve_new", `SELECT 'cve_new' AS kind, cve_id AS key,
		        printf('%g %s', cvss, CASE WHEN kev = 1 THEN 'kev' ELSE '' END) AS detail
		 FROM cves WHERE first_run_id = ?`, "cve_id", 1, "", ""},
	{"cve_changed", `SELECT 'cve_changed' AS kind, cve_id AS key,
		        printf('%g %s', cvss, CASE WHEN kev = 1 THEN 'kev' ELSE '' END) AS detail
		 FROM cves WHERE last_changed_run_id = ? AND first_run_id <> ?`, "cve_id", 2, "", ""},
	{"mail_new", `SELECT 'mail_new' AS kind, finding_id || ' ' || protocol || ' ' || detail AS key,
		        severity AS detail
		 FROM mail WHERE first_run_id = ?`, "finding_id || ' ' || protocol || ' ' || detail", 1, "", ""},
	{"mail_record_new", `SELECT 'mail_record_new' AS kind,
		        protocol || ' ' || detail_key || ' ' || detail_value AS key,
		        detail_value AS detail
		 FROM mail_records WHERE first_run_id = ?`,
		"protocol || ' ' || detail_key || ' ' || detail_value", 1, "", ""},
}

// ListDelta returns the rows stamped for runID. kind narrows to one
// kind and is a plain filter, not an enum: an unknown value simply
// matches nothing. query is a substring filter on the emitted row key.
// Rows written before stamping existed carry 0 and are never reported.
func (d *DB) ListDelta(ctx context.Context, runID int64, kind, query string, limit int) ([]DeltaRow, error) {
	parts, args := buildDeltaParts(runID, kind, query, "", "")
	if len(parts) == 0 {
		return nil, nil
	}
	merged := strings.Join(parts, " UNION ALL ") + ` ORDER BY kind, key LIMIT ?`
	args = append(args, limit)
	return d.queryDeltaRows(ctx, merged, args)
}

// DeltaKindCounts returns the latest-run delta counts grouped by kind.
func (d *DB) DeltaKindCounts(ctx context.Context, runID int64) ([]DeltaKindCount, error) {
	parts, args := buildDeltaParts(runID, "", "", "", "")
	return d.queryDeltaKindCounts(ctx, parts, args)
}

// DeltaKindCountsScoped returns the latest-run delta counts grouped by
// kind, restricted to the supplied in-scope hostnames and IPs. Kinds
// without host or IP attribution remain target-wide. Entity filters
// run in bounded chunks so large inventories never exceed SQLite's
// bind-variable limit.
func (d *DB) DeltaKindCountsScoped(
	ctx context.Context, runID int64, hostnames, ips []string,
) ([]DeltaKindCount, error) {
	var global, hostOnly, ipOnly, bothOrigin, bothHostIP []deltaBranch
	for _, branch := range deltaBranches {
		switch {
		case branch.hostCond == "" && branch.ipCond == "":
			global = append(global, branch)
		case branch.hostCond != "" && branch.ipCond == "":
			hostOnly = append(hostOnly, branch)
		case branch.hostCond == "" && branch.ipCond != "":
			ipOnly = append(ipOnly, branch)
		case strings.Contains(branch.hostCond, "origin_kind"):
			bothOrigin = append(bothOrigin, branch)
		default:
			bothHostIP = append(bothHostIP, branch)
		}
	}
	totals := map[string]int{}
	queryGroup := func(branches []deltaBranch, chunkHosts, chunkIPs []string) error {
		if len(branches) == 0 {
			return nil
		}
		parts, args := buildBranchDeltaParts(runID, branches, chunkHosts, chunkIPs)
		counts, err := d.queryDeltaKindCounts(ctx, parts, args)
		if err != nil {
			return err
		}
		for _, row := range counts {
			totals[row.Kind] += row.Count
		}
		return nil
	}
	if err := queryGroup(global, nil, nil); err != nil {
		return nil, err
	}
	const chunkSize = 500
	for start := 0; start < len(hostnames); start += chunkSize {
		end := start + chunkSize
		if end > len(hostnames) {
			end = len(hostnames)
		}
		chunk := hostnames[start:end]
		if err := queryGroup(hostOnly, chunk, nil); err != nil {
			return nil, err
		}
		if err := queryGroup(bothOrigin, chunk, nil); err != nil {
			return nil, err
		}
		if err := queryGroup(bothHostIP, chunk, nil); err != nil {
			return nil, err
		}
	}
	for start := 0; start < len(ips); start += chunkSize {
		end := start + chunkSize
		if end > len(ips) {
			end = len(ips)
		}
		chunk := ips[start:end]
		if err := queryGroup(ipOnly, nil, chunk); err != nil {
			return nil, err
		}
		if err := queryGroup(bothOrigin, nil, chunk); err != nil {
			return nil, err
		}
		if len(hostnames) == 0 {
			if err := queryGroup(bothHostIP, nil, chunk); err != nil {
				return nil, err
			}
		}
	}
	out := make([]DeltaKindCount, 0, len(totals))
	for kind, count := range totals {
		out = append(out, DeltaKindCount{Kind: kind, Count: count})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Kind < out[j].Kind })
	return out, nil
}

func (d *DB) queryDeltaKindCounts(ctx context.Context, parts []string, args []any) ([]DeltaKindCount, error) {
	if len(parts) == 0 {
		return nil, nil
	}
	query := "SELECT kind, COUNT(*) AS count FROM (" + strings.Join(parts, " UNION ALL ") +
		") GROUP BY kind ORDER BY kind"
	rows, err := d.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, wrap("count delta kinds", err)
	}
	defer rows.Close()
	var out []DeltaKindCount
	for rows.Next() {
		var row DeltaKindCount
		if err := rows.Scan(&row.Kind, &row.Count); err != nil {
			return nil, wrap("scan delta kind count", err)
		}
		out = append(out, row)
	}
	return out, wrap("iterate delta kind counts", rows.Err())
}

func buildBranchDeltaParts(
	runID int64, branches []deltaBranch, hostnames, ips []string,
) ([]string, []any) {
	var parts []string
	var args []any
	for _, branch := range branches {
		cond, condArgs, include := scopedBranchCond(branch, hostnames, ips)
		if !include {
			continue
		}
		text := branch.sql
		for i := 0; i < branch.stampArgs; i++ {
			args = append(args, runID)
		}
		if cond != "" {
			text += ` AND (` + cond + `)`
			args = append(args, condArgs...)
		}
		parts = append(parts, text)
	}
	return parts, args
}

func scopedBranchCond(branch deltaBranch, hostnames, ips []string) (string, []any, bool) {
	var clauses []string
	var args []any
	if branch.hostCond != "" && len(hostnames) > 0 {
		clause, clauseArgs := deltaInCond(branch.hostCond, hostnames)
		clauses = append(clauses, clause)
		args = append(args, clauseArgs...)
	}
	if branch.ipCond != "" && len(ips) > 0 {
		clause, clauseArgs := deltaInCond(branch.ipCond, ips)
		clauses = append(clauses, clause)
		args = append(args, clauseArgs...)
	}
	if branch.hostCond == "" && branch.ipCond == "" {
		return "", nil, true
	}
	if len(clauses) == 0 {
		return "", nil, false
	}
	return strings.Join(clauses, " OR "), args, true
}

func deltaInCond(cond string, values []string) (string, []any) {
	placeholders := make([]string, len(values))
	args := make([]any, len(values))
	for i, value := range values {
		placeholders[i] = "?"
		args[i] = value
	}
	return strings.Replace(cond, "= ?", "IN ("+strings.Join(placeholders, ", ")+")", 1), args
}

// HostDeltaRows returns the latest-run delta rows scoped to one host.
func (d *DB) HostDeltaRows(ctx context.Context, runID int64, hostname string, limit int) ([]DeltaRow, error) {
	parts, args := buildDeltaParts(runID, "", "", hostname, "")
	if len(parts) == 0 {
		return nil, nil
	}
	merged := strings.Join(parts, " UNION ALL ") + ` ORDER BY kind, key`
	if limit > 0 {
		merged += ` LIMIT ?`
		args = append(args, limit)
	}
	return d.queryDeltaRows(ctx, merged, args)
}

// IPDeltaRows returns the latest-run delta rows scoped to one IP.
func (d *DB) IPDeltaRows(ctx context.Context, runID int64, ip string, limit int) ([]DeltaRow, error) {
	parts, args := buildDeltaParts(runID, "", "", "", ip)
	if len(parts) == 0 {
		return nil, nil
	}
	merged := strings.Join(parts, " UNION ALL ") + ` ORDER BY kind, key`
	if limit > 0 {
		merged += ` LIMIT ?`
		args = append(args, limit)
	}
	return d.queryDeltaRows(ctx, merged, args)
}

func buildDeltaParts(runID int64, kind, query, hostname, ip string) ([]string, []any) {
	var parts []string
	var args []any
	for _, branch := range deltaBranches {
		if kind != "" && kind != branch.name {
			continue
		}
		if hostname != "" && branch.hostCond == "" {
			continue
		}
		if ip != "" && branch.ipCond == "" {
			continue
		}
		text := branch.sql
		for i := 0; i < branch.stampArgs; i++ {
			args = append(args, runID)
		}
		if hostname != "" {
			text += ` AND (` + branch.hostCond + `)`
			args = append(args, hostname)
		}
		if ip != "" {
			text += ` AND (` + branch.ipCond + `)`
			args = append(args, ip)
		}
		if query != "" {
			text += ` AND (` + branch.keyExpr + `) LIKE ? ESCAPE '\'`
			args = append(args, "%"+escapeLike(query)+"%")
		}
		parts = append(parts, text)
	}
	return parts, args
}

func (d *DB) queryDeltaRows(ctx context.Context, merged string, args []any) ([]DeltaRow, error) {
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
