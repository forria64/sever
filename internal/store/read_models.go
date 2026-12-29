package store

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// GroupRow is one generic evidence row inside a host or IP detail group.
type GroupRow struct {
	Values           map[string]string
	URL              string
	FirstRunID       int64
	LastChangedRunID int64
}

// DetailGroup is one titled group of evidence rows.
type DetailGroup struct {
	Key       string
	Name      string
	Rows      []GroupRow
	Total     int
	Skipped   int
	Truncated bool
}

// DetailQuery selects one detail group and its row window.
type DetailQuery struct {
	Group  string
	Limit  int
	Cursor int
}

// ErrUnknownDetailGroup reports a group key that no detail query owns.
var ErrUnknownDetailGroup = errors.New("unknown detail group")

func detailGroupKey(name string) string {
	return strings.ToLower(strings.ReplaceAll(name, " ", "_"))
}

// HostInventoryRow is one canonical subdomain inventory row.
type HostInventoryRow struct {
	Hostname   string
	GateClass  string
	GateSignal string
	Resolution string
	Sources    []string
	IPs        []string
	FirstRunID int64
	LiveRunID  int64
}

// ObservedHostValue is one structured host-like value with its source.
type ObservedHostValue struct {
	Value  string
	Source string
}

// IPInventoryRow is one row of the IP inventory union.
type IPInventoryRow struct {
	IP               string
	PTR              string
	ASN              int
	ASNName          string
	Prefix           string
	Country          string
	Proxied          bool
	Hosting          string
	InternetDBPorts  []string
	InternetDBCPEs   []string
	InternetDBTags   []string
	Hosts            []string
	DNSOwners        []string
	PortCount        int
	CrawlOutcome     string
	FirstRunID       int64
	LastChangedRunID int64
}

// HostInventoryRows returns canonical host rows; limit <= 0 returns all.
func (d *DB) HostInventoryRows(ctx context.Context, limit int) ([]HostInventoryRow, error) {
	query := `SELECT hostname, sources, ips, gate_class, gate_signal, resolution,
	        first_run_id, live_run_id
	 FROM subdomains ORDER BY hostname`
	args := []any{}
	if limit > 0 {
		query += ` LIMIT ?`
		args = append(args, limit)
	}
	rows, err := d.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, wrap("list host inventory", err)
	}
	defer rows.Close()
	var out []HostInventoryRow
	for rows.Next() {
		var row HostInventoryRow
		var sources, ips string
		if err := rows.Scan(&row.Hostname, &sources, &ips, &row.GateClass,
			&row.GateSignal, &row.Resolution, &row.FirstRunID, &row.LiveRunID); err != nil {
			return nil, wrap("scan host inventory", err)
		}
		row.Sources = splitPack(sources)
		row.IPs = splitPack(ips)
		out = append(out, row)
	}
	return out, wrap("iterate host inventory", rows.Err())
}

// ObservedHostValues returns all structured host-like values with source tags.
func (d *DB) ObservedHostValues(ctx context.Context) ([]ObservedHostValue, error) {
	var out []ObservedHostValue
	addQueries := []struct {
		source string
		query  string
	}{
		{"subdomain", `SELECT hostname FROM subdomains`},
		{"url", `SELECT hostname FROM urls WHERE hostname <> ''`},
		{"endpoint", `SELECT hostname FROM js_endpoints WHERE hostname <> ''`},
		{"secret", `SELECT hostname FROM js_secrets WHERE hostname <> ''`},
		{"source_map", `SELECT hostname FROM js_source_maps WHERE hostname <> ''`},
		{"route", `SELECT hostname FROM routes WHERE hostname <> ''`},
		{"form", `SELECT hostname FROM forms WHERE hostname <> ''`},
		{"field", `SELECT hostname FROM custom_fields WHERE hostname <> ''`},
		{"version", `SELECT hostname FROM tech_versions WHERE hostname <> ''`},
		{"pulse", `SELECT hostname FROM pulse_results WHERE hostname <> ''`},
		{"bundle", `SELECT bundle_host FROM js_bundles WHERE bundle_host <> ''`},
		{"dep", `SELECT hostname FROM bundle_deps WHERE hostname <> ''`},
		{"page", `SELECT hostname FROM pages WHERE hostname <> ''`},
		{"doc", `SELECT hostname FROM docs WHERE hostname <> ''`},
		{"spec", `SELECT hostname FROM specs WHERE hostname <> ''`},
		{"spec_route", `SELECT hostname FROM spec_routes WHERE hostname <> ''`},
		{"param", `SELECT hostname FROM params WHERE hostname <> ''`},
		{"id_shape", `SELECT hostname FROM id_shapes WHERE hostname <> ''`},
		{"host_tag", `SELECT hostname FROM host_tags WHERE hostname <> ''`},
		{"header", `SELECT hostname FROM page_headers WHERE hostname <> ''`},
		{"cookie", `SELECT hostname FROM page_cookies WHERE hostname <> ''`},
		{"auth_header", `SELECT hostname FROM auth_headers WHERE hostname <> ''`},
		{"sink", `SELECT hostname FROM sinks WHERE hostname <> ''`},
		{"cat", `SELECT hostname FROM cats WHERE hostname <> ''`},
		{"enum_path", `SELECT hostname FROM enum_paths WHERE hostname <> ''`},
		{"dns_owner", `SELECT owner FROM dns WHERE owner <> ''`},
		{"dns_value", `SELECT value FROM dns WHERE rtype IN ('CNAME','MX','NS','PTR') AND value <> ''`},
		{"ptr", `SELECT ptr FROM ip_records WHERE ptr <> ''`},
		{"reverse_sweep", `SELECT reverse_sweep_names FROM ip_records WHERE reverse_sweep_names <> ''`},
		{"mail_mx", `SELECT detail_value FROM mail_records
		 WHERE lower(protocol) IN ('mx','ptr','ns','cname') OR lower(detail_key) LIKE '%host%'`},
	}
	for _, item := range addQueries {
		rows, err := d.db.QueryContext(ctx, item.query)
		if err != nil {
			return nil, wrap("observed host query", err)
		}
		packed := strings.Contains(item.query, "reverse_sweep_names")
		for rows.Next() {
			var value string
			if err := rows.Scan(&value); err != nil {
				_ = rows.Close()
				return nil, wrap("scan observed host", err)
			}
			values := []string{value}
			if packed {
				values = splitPack(value)
			}
			for _, v := range values {
				if strings.TrimSpace(v) != "" {
					out = append(out, ObservedHostValue{Value: v, Source: item.source})
				}
			}
		}
		if err := rows.Close(); err != nil {
			return nil, wrap("close observed host", err)
		}
		if err := rows.Err(); err != nil {
			return nil, wrap("iterate observed host", err)
		}
	}
	portRows, err := d.db.QueryContext(ctx, `SELECT hostnames FROM ports WHERE hostnames <> ''`)
	if err != nil {
		return nil, wrap("observed port hosts", err)
	}
	for portRows.Next() {
		var packed string
		if err := portRows.Scan(&packed); err != nil {
			_ = portRows.Close()
			return nil, wrap("scan observed port host", err)
		}
		for _, v := range splitPack(packed) {
			out = append(out, ObservedHostValue{Value: v, Source: "port_san"})
		}
	}
	if err := portRows.Close(); err != nil {
		return nil, wrap("close observed port hosts", err)
	}
	if err := portRows.Err(); err != nil {
		return nil, wrap("iterate observed port hosts", err)
	}
	return out, nil
}

type detailSearchSource struct {
	table   string
	keyExpr string
	where   string
	columns []string
}

var hostDetailSearchSources = []detailSearchSource{
	{"dns", "owner", "", []string{"owner", "rtype", "value"}},
	{"host_ips", "hostname", "", []string{"ip"}},
	{"host_tags", "hostname", "", []string{"tag", "source"}},
	{"takeover", "hostname", "", []string{"cname_target", "service", "viability", "evidence"}},
	{"pulse_results", "hostname", "", []string{"url", "classification", "title", "final_url", "denial_shape"}},
	{"urls", "hostname", "", []string{"url", "sources"}},
	{"pages", "hostname", "", []string{"url", "title", "content_type", "tech", "body_hash", "error"}},
	{"docs", "hostname", "", []string{"url", "doc_type"}},
	{"js_bundles", "bundle_host", "", []string{"url", "bundler", "body_hash", "blob_hash", "error"}},
	{"js_source_maps", "hostname", "", []string{"bundle_url", "map_url", "secret_labels", "error"}},
	{"js_endpoints", "hostname", "", []string{"endpoint", "bundle_url"}},
	{"js_secrets", "hostname", "", []string{"label", "preview", "bundle_url", "confidence"}},
	{"routes", "hostname", "", []string{"route", "params", "bundle_url", "framework"}},
	{"bundle_deps", "hostname", "", []string{"package", "pinned_version", "bundle_url", "provenance"}},
	{"forms", "hostname", "", []string{"page_url", "action", "method", "enctype", "fields"}},
	{"custom_fields", "hostname", "", []string{"name", "value", "part", "source_url"}},
	{"tech_versions", "hostname", "", []string{"product", "version", "source", "source_url"}},
	{"page_headers", "hostname", "", []string{"url", "name", "value"}},
	{"page_cookies", "hostname", "", []string{"url", "name", "same_site", "path", "domain"}},
	{"auth_headers", "hostname", "", []string{"name", "bundle_url"}},
	{"sinks", "hostname", "", []string{"bundle_url", "name", "receiver", "preview"}},
	{"cats", "hostname", "", []string{"url", "name"}},
	{"specs", "hostname", "", []string{"url", "kind", "format", "spec_version", "api_version", "title"}},
	{"spec_routes", "hostname", "", []string{"spec_url", "route", "method", "params", "auth"}},
	{"params", "hostname", "", []string{"name", "location", "source_url"}},
	{"id_shapes", "hostname", "", []string{"shape", "prefix", "source_url"}},
	{"enum_paths", "hostname", "", []string{"path", "url", "kind", "content_type", "redirect_to"}},
	{"cve_origins", "origin_key", "origin_kind = 'host'",
		[]string{"cve_id", "product", "version", "source", "evidence_url"}},
}

var ipDetailSearchSources = []detailSearchSource{
	{"ip_records", "ip", "", []string{"ip", "ptr", "asn_name", "prefix", "country", "hosting",
		"internetdb_ports", "internetdb_cpes", "internetdb_tags"}},
	{"host_ips", "ip", "", []string{"hostname"}},
	{"ports", "ip", "", []string{"service", "product", "version", "hostnames"}},
	{"crawl_health", "ip", "", []string{"outcome", "previous_outcome"}},
	{"dns", "value", "rtype IN ('A','AAAA')", []string{"owner", "rtype"}},
	{"cve_origins", "origin_key", "origin_kind = 'ip'",
		[]string{"cve_id", "product", "version", "source", "evidence_url"}},
}

// HostSearchMatches returns hosts whose detail rows match the query.
func (d *DB) HostSearchMatches(ctx context.Context, query string) (map[string]bool, error) {
	return d.detailSearchMatches(ctx, hostDetailSearchSources, query, func(value string) string {
		value = strings.ToLower(strings.TrimSpace(value))
		return strings.TrimSuffix(value, ".")
	})
}

// IPSearchMatches returns IPs whose detail rows match the query.
func (d *DB) IPSearchMatches(ctx context.Context, query string) (map[string]bool, error) {
	return d.detailSearchMatches(ctx, ipDetailSearchSources, query, func(value string) string {
		return strings.TrimSpace(value)
	})
}

func (d *DB) detailSearchMatches(
	ctx context.Context, sources []detailSearchSource, query string, normalize func(string) string,
) (map[string]bool, error) {
	pattern := "%" + escapeLike(query) + "%"
	parts := make([]string, 0, len(sources))
	args := make([]any, 0, len(sources)*6)
	for _, source := range sources {
		conditions := make([]string, 0, len(source.columns))
		for _, column := range source.columns {
			conditions = append(conditions, column+` LIKE ? ESCAPE '\'`)
			args = append(args, pattern)
		}
		where := "(" + strings.Join(conditions, " OR ") + ") AND " + source.keyExpr + " <> ''"
		if source.where != "" {
			where += " AND " + source.where
		}
		//nolint:gosec // table and column names are fixed schema constants; values are bound parameters.
		parts = append(parts, "SELECT "+source.keyExpr+" AS k FROM "+source.table+" WHERE "+where)
	}
	//nolint:gosec // fixed schema fragments; values are bound parameters.
	querySQL := "SELECT DISTINCT k FROM (" + strings.Join(parts, " UNION ") + ")"
	rows, err := d.db.QueryContext(ctx, querySQL, args...)
	if err != nil {
		return nil, wrap("detail search", err)
	}
	defer rows.Close()
	matches := map[string]bool{}
	for rows.Next() {
		var value string
		if err := rows.Scan(&value); err != nil {
			return nil, wrap("scan detail search", err)
		}
		if key := normalize(value); key != "" {
			matches[key] = true
		}
	}
	return matches, wrap("iterate detail search", rows.Err())
}

// HostDetailGroups returns grouped host evidence rows.
func (d *DB) HostDetailGroups(ctx context.Context, host string, opts DetailQuery) ([]DetailGroup, error) {
	if opts.Group != "" && opts.Cursor < 0 {
		return nil, fmt.Errorf("detail cursor must not be negative: %d", opts.Cursor)
	}
	limit := opts.Limit
	type spec struct {
		name  string
		query string
		args  []any
	}
	specs := []spec{
		{"DNS", `SELECT owner AS Owner, rtype AS Type, value AS Value, ttl AS TTL,
		 first_run_id AS __first_run, last_changed_run_id AS __last_changed
		 FROM dns WHERE owner = ? ORDER BY rtype, value LIMIT ?`, []any{host, limit}},
		{"Resolution", `SELECT ip AS IP, first_run_id AS __first_run, last_changed_run_id AS __last_changed
		 FROM host_ips WHERE hostname = ? ORDER BY ip LIMIT ?`, []any{host, limit}},
		{"Host tags", `SELECT tag AS Tag, source AS Source, first_run_id AS __first_run,
		 last_changed_run_id AS __last_changed
		 FROM host_tags WHERE hostname = ? ORDER BY tag, source LIMIT ?`, []any{host, limit}},
		{"Takeover", `SELECT cname_target AS CNAME, service AS Service, viability AS Viability,
		 confirmed AS Confirmed, evidence AS Evidence, first_run_id AS __first_run,
		 last_changed_run_id AS __last_changed FROM takeover WHERE hostname = ?
		 ORDER BY hostname LIMIT ?`, []any{host, limit}},
		{"Pulse", `SELECT url AS URL, classification AS Classification, status_code AS Status,
		 title AS Title, final_url AS FinalURL, checked_at AS Checked,
		 first_checked_run_id AS __first_run,
		 CASE WHEN previous_classification <> '' AND previous_classification <> classification
		      THEN checked_run_id ELSE 0 END AS __last_changed
		 FROM pulse_results WHERE hostname = ? ORDER BY url LIMIT ?`, []any{host, limit}},
		{"URLs", `SELECT url AS URL, sources AS Sources, first_run_id AS __first_run,
		 last_changed_run_id AS __last_changed FROM urls WHERE hostname = ? ORDER BY url LIMIT ?`,
			[]any{host, limit}},
		{"Pages", `SELECT url AS URL, status_code AS Status, title AS Title, content_type AS ContentType,
		 tech AS Tech, body_hash AS BodyHash, error AS Error, denial_shape AS DenialShape,
		 rendered AS Rendered, first_run_id AS __first_run, last_changed_run_id AS __last_changed
		 FROM pages WHERE hostname = ? ORDER BY url LIMIT ?`, []any{host, limit}},
		{"Docs", `SELECT url AS URL, doc_type AS Kind, status_code AS Status,
		 first_run_id AS __first_run, last_changed_run_id AS __last_changed
		 FROM docs WHERE hostname = ? ORDER BY url LIMIT ?`, []any{host, limit}},
		{"Bundles", `SELECT url AS URL, bundle_host AS Host, status_code AS Status,
		 bundler AS Bundler, size_bytes AS Size, body_hash AS BodyHash, blob_hash AS BlobHash,
		 error AS Error, first_run_id AS __first_run, last_changed_run_id AS __last_changed
		 FROM js_bundles WHERE bundle_host = ? ORDER BY url LIMIT ?`, []any{host, limit}},
		{"Source maps", `SELECT bundle_url AS BundleURL, map_url AS MapURL, status_code AS Status,
		 source_count AS Sources, secret_labels AS Secrets, size_bytes AS Size, error AS Error,
		 first_run_id AS __first_run, last_changed_run_id AS __last_changed
		 FROM js_source_maps WHERE hostname = ? ORDER BY bundle_url LIMIT ?`, []any{host, limit}},
		{"Endpoints", `SELECT endpoint AS Endpoint, bundle_url AS BundleURL, in_scope AS InScope,
		 first_run_id AS __first_run, last_changed_run_id AS __last_changed
		 FROM js_endpoints WHERE hostname = ? ORDER BY endpoint, bundle_url LIMIT ?`, []any{host, limit}},
		{"Secrets", `SELECT label AS Label, preview AS Preview, bundle_url AS BundleURL,
		 confidence AS Confidence, first_run_id AS __first_run, last_changed_run_id AS __last_changed
		 FROM js_secrets WHERE hostname = ? ORDER BY label, preview, bundle_url LIMIT ?`, []any{host, limit}},
		{"Routes", `SELECT route AS Route, params AS Params, bundle_url AS BundleURL,
		 framework AS Framework, first_run_id AS __first_run, last_changed_run_id AS __last_changed
		 FROM routes WHERE hostname = ? ORDER BY route, bundle_url LIMIT ?`, []any{host, limit}},
		{"Bundle deps", `SELECT package AS Package, pinned_version AS Version,
		 bundle_url AS BundleURL, provenance AS Provenance, first_run_id AS __first_run,
		 last_changed_run_id AS __last_changed FROM bundle_deps WHERE hostname = ?
		 ORDER BY package, bundle_url LIMIT ?`, []any{host, limit}},
		{"Forms", `SELECT page_url AS PageURL, action AS Action, method AS Method,
		 enctype AS Enctype, fields AS Fields, first_run_id AS __first_run,
		 last_changed_run_id AS __last_changed FROM forms WHERE hostname = ?
		 ORDER BY page_url, action, method LIMIT ?`, []any{host, limit}},
		{"Custom fields", `SELECT name AS Name, value AS Value, part AS Part, source_url AS SourceURL,
		 first_run_id AS __first_run, last_changed_run_id AS __last_changed
		 FROM custom_fields WHERE hostname = ? ORDER BY name, value, source_url LIMIT ?`, []any{host, limit}},
		{"Tech versions", `SELECT product AS Product, version AS Version, source AS Source,
		 source_url AS SourceURL, first_run_id AS __first_run, last_changed_run_id AS __last_changed
		 FROM tech_versions WHERE hostname = ?
		 ORDER BY product, version, source, source_url LIMIT ?`, []any{host, limit}},
		{"Headers", `SELECT url AS URL, name AS Name, value AS Value, first_run_id AS __first_run,
		 last_changed_run_id AS __last_changed FROM page_headers WHERE hostname = ?
		 ORDER BY url, name LIMIT ?`, []any{host, limit}},
		{"Cookies", `SELECT url AS URL, name AS Name, http_only AS HTTPOnly, secure AS Secure,
		 same_site AS SameSite, path AS Path, domain AS Domain, max_age AS MaxAge,
		 first_run_id AS __first_run, last_changed_run_id AS __last_changed
		 FROM page_cookies WHERE hostname = ?
		 ORDER BY url, name, path, domain LIMIT ?`, []any{host, limit}},
		{"Auth headers", `SELECT name AS Name, bundle_url AS BundleURL, first_run_id AS __first_run,
		 last_changed_run_id AS __last_changed FROM auth_headers WHERE hostname = ?
		 ORDER BY name, bundle_url LIMIT ?`, []any{host, limit}},
		{"Sinks", `SELECT bundle_url AS BundleURL, name AS Name, receiver AS Receiver,
		 preview AS Preview, offset AS Offset, first_run_id AS __first_run,
		 last_changed_run_id AS __last_changed FROM sinks WHERE hostname = ?
		 ORDER BY bundle_url, name, offset LIMIT ?`, []any{host, limit}},
		{"Cats", `SELECT url AS URL, name AS Name, count AS Count, first_run_id AS __first_run,
		 last_changed_run_id AS __last_changed FROM cats WHERE hostname = ?
		 ORDER BY count DESC, url, name LIMIT ?`, []any{host, limit}},
		{"Specs", `SELECT url AS URL, kind AS Kind, format AS Format, spec_version AS SpecVersion,
		 api_version AS APIVersion, status_code AS Status, title AS Title,
		 route_count AS Routes, server_count AS Servers, first_run_id AS __first_run,
		 last_changed_run_id AS __last_changed FROM specs WHERE hostname = ?
		 ORDER BY url LIMIT ?`, []any{host, limit}},
		{"Spec routes", `SELECT spec_url AS SpecURL, route AS Route, method AS Method,
		 params AS Params, auth AS Auth, first_run_id AS __first_run,
		 last_changed_run_id AS __last_changed FROM spec_routes WHERE hostname = ?
		 ORDER BY spec_url, route, method LIMIT ?`, []any{host, limit}},
		{"Params", `SELECT name AS Name, location AS Location, source_url AS SourceURL,
		 first_run_id AS __first_run, last_changed_run_id AS __last_changed
		 FROM params WHERE hostname = ? ORDER BY name, location, source_url LIMIT ?`, []any{host, limit}},
		{"ID shapes", `SELECT shape AS Shape, prefix AS Prefix, source_url AS SourceURL,
		 first_run_id AS __first_run, last_changed_run_id AS __last_changed
		 FROM id_shapes WHERE hostname = ? ORDER BY shape, prefix, source_url LIMIT ?`, []any{host, limit}},
		{"Enum paths", `SELECT path AS Path, url AS URL, kind AS Kind, status_code AS Status,
		 content_type AS ContentType, body_bytes AS Bytes, redirect_to AS Redirect,
		 baseline_status AS Baseline, first_run_id AS __first_run,
		 last_changed_run_id AS __last_changed FROM enum_paths WHERE hostname = ?
		 ORDER BY path LIMIT ?`, []any{host, limit}},
		{"CVEs", `SELECT cve_id AS CVE, origin_kind AS OriginKind, origin_key AS Origin,
		 product AS Product, version AS Version, source AS Source, evidence_url AS EvidenceURL,
		 first_run_id AS __first_run, last_changed_run_id AS __last_changed
		 FROM cve_origins WHERE origin_kind = 'host' AND origin_key = ?
		 ORDER BY cve_id, product, version, source LIMIT ?`, []any{host, limit}},
	}
	var groups []DetailGroup
	matched := false
	cursor := opts.Cursor
	if opts.Group == "" || cursor < 0 {
		cursor = 0
	}
	for _, item := range specs {
		key := detailGroupKey(item.name)
		if opts.Group != "" && key != opts.Group {
			continue
		}
		matched = true
		total, err := d.queryGroupTotal(ctx, item.query, item.args)
		if err != nil {
			return nil, err
		}
		rows, err := d.queryGroupPage(ctx, item.query, item.args, opts.Limit, cursor)
		if err != nil {
			return nil, err
		}
		if len(rows) == 0 && total == 0 {
			continue
		}
		skipped := detailGroupRemaining(total, cursor, len(rows))
		groups = append(groups, DetailGroup{
			Key: key, Name: item.name, Rows: rows, Total: total,
			Skipped: skipped, Truncated: skipped > 0,
		})
	}
	if opts.Group != "" && !matched {
		return nil, ErrUnknownDetailGroup
	}
	return groups, nil
}

// IPInventoryRows returns the complete known-IP inventory up to limit.
func (d *DB) IPInventoryRows(ctx context.Context, limit int) ([]IPInventoryRow, error) {
	byIP := map[string]*IPInventoryRow{}
	ensure := func(ip string) *IPInventoryRow {
		row := byIP[ip]
		if row == nil {
			row = &IPInventoryRow{IP: ip}
			byIP[ip] = row
		}
		return row
	}
	rows, err := d.db.QueryContext(ctx,
		`SELECT ip, ptr, asn, asn_name, prefix, country, proxied, hosting,
		        internetdb_ports, internetdb_cpes, internetdb_tags,
		        first_run_id, last_changed_run_id FROM ip_records ORDER BY ip`)
	if err != nil {
		return nil, wrap("list ip inventory", err)
	}
	for rows.Next() {
		var row IPInventoryRow
		var proxied int
		var ports, cpes, tags string
		if err := rows.Scan(&row.IP, &row.PTR, &row.ASN, &row.ASNName, &row.Prefix,
			&row.Country, &proxied, &row.Hosting, &ports, &cpes, &tags,
			&row.FirstRunID, &row.LastChangedRunID); err != nil {
			_ = rows.Close()
			return nil, wrap("scan ip inventory", err)
		}
		row.Proxied = proxied == 1
		row.InternetDBPorts = splitPack(ports)
		row.InternetDBCPEs = splitPack(cpes)
		row.InternetDBTags = splitPack(tags)
		byIP[row.IP] = &row
	}
	if err := rows.Close(); err != nil {
		return nil, wrap("close ip inventory", err)
	}
	if err := rows.Err(); err != nil {
		return nil, wrap("iterate ip inventory", err)
	}
	hostRows, err := d.db.QueryContext(ctx,
		`SELECT ip, hostname, first_run_id, last_changed_run_id FROM host_ips ORDER BY ip, hostname`)
	if err != nil {
		return nil, wrap("list ip hosts", err)
	}
	for hostRows.Next() {
		var ip, hostname string
		var first, last int64
		if err := hostRows.Scan(&ip, &hostname, &first, &last); err != nil {
			_ = hostRows.Close()
			return nil, wrap("scan ip host", err)
		}
		row := ensure(ip)
		row.Hosts = append(row.Hosts, hostname)
		if row.FirstRunID == 0 || (first != 0 && first < row.FirstRunID) {
			row.FirstRunID = first
		}
		if last > row.LastChangedRunID {
			row.LastChangedRunID = last
		}
	}
	if err := hostRows.Close(); err != nil {
		return nil, wrap("close ip hosts", err)
	}
	if err := hostRows.Err(); err != nil {
		return nil, wrap("iterate ip hosts", err)
	}
	portRows, err := d.db.QueryContext(ctx,
		`SELECT ip, COUNT(*), MIN(first_run_id), MAX(last_changed_run_id)
		 FROM ports GROUP BY ip`)
	if err != nil {
		return nil, wrap("list ip ports", err)
	}
	for portRows.Next() {
		var ip string
		var count int
		var first, last int64
		if err := portRows.Scan(&ip, &count, &first, &last); err != nil {
			_ = portRows.Close()
			return nil, wrap("scan ip port", err)
		}
		row := ensure(ip)
		row.PortCount = count
		if row.FirstRunID == 0 || (first != 0 && first < row.FirstRunID) {
			row.FirstRunID = first
		}
		if last > row.LastChangedRunID {
			row.LastChangedRunID = last
		}
	}
	if err := portRows.Close(); err != nil {
		return nil, wrap("close ip ports", err)
	}
	if err := portRows.Err(); err != nil {
		return nil, wrap("iterate ip ports", err)
	}
	crawlRows, err := d.db.QueryContext(ctx,
		`SELECT c.ip, c.outcome FROM crawl_health c
		 JOIN (SELECT ip, MAX(run_id) AS run_id FROM crawl_health GROUP BY ip) latest
		   ON c.ip = latest.ip AND c.run_id = latest.run_id`)
	if err != nil {
		return nil, wrap("list ip crawl", err)
	}
	for crawlRows.Next() {
		var ip, outcome string
		if err := crawlRows.Scan(&ip, &outcome); err != nil {
			_ = crawlRows.Close()
			return nil, wrap("scan ip crawl", err)
		}
		ensure(ip).CrawlOutcome = outcome
	}
	if err := crawlRows.Close(); err != nil {
		return nil, wrap("close ip crawl", err)
	}
	if err := crawlRows.Err(); err != nil {
		return nil, wrap("iterate ip crawl", err)
	}
	dnsRows, err := d.db.QueryContext(ctx,
		`SELECT DISTINCT value, owner FROM dns
		 WHERE rtype IN ('A','AAAA') AND value <> '' AND owner <> ''
		 ORDER BY value, owner`)
	if err != nil {
		return nil, wrap("list ip dns", err)
	}
	for dnsRows.Next() {
		var ip, owner string
		if err := dnsRows.Scan(&ip, &owner); err != nil {
			_ = dnsRows.Close()
			return nil, wrap("scan ip dns", err)
		}
		row := ensure(ip)
		row.DNSOwners = append(row.DNSOwners, owner)
	}
	if err := dnsRows.Close(); err != nil {
		return nil, wrap("close ip dns", err)
	}
	if err := dnsRows.Err(); err != nil {
		return nil, wrap("iterate ip dns", err)
	}
	out := make([]IPInventoryRow, 0, len(byIP))
	for _, row := range byIP {
		out = append(out, *row)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].IP < out[j].IP })
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

// IPDetailGroups returns grouped IP evidence rows.
func (d *DB) IPDetailGroups(ctx context.Context, ip string, opts DetailQuery) ([]DetailGroup, error) {
	if opts.Group != "" && opts.Cursor < 0 {
		return nil, fmt.Errorf("detail cursor must not be negative: %d", opts.Cursor)
	}
	limit := opts.Limit
	specs := []struct {
		name  string
		query string
		args  []any
	}{
		{"Attribution", `SELECT ip AS IP, ptr AS PTR, asn AS ASN, asn_name AS ASNName,
		 prefix AS Prefix, country AS Country, proxied AS Proxied, hosting AS Hosting,
		 first_run_id AS __first_run, last_changed_run_id AS __last_changed
		 FROM ip_records WHERE ip = ? ORDER BY ip LIMIT ?`, []any{ip, limit}},
		{"InternetDB", `SELECT internetdb_ports AS Ports, internetdb_cpes AS CPEs,
		 internetdb_tags AS Tags, first_run_id AS __first_run,
		 last_changed_run_id AS __last_changed FROM ip_records WHERE ip = ? ORDER BY ip LIMIT ?`,
			[]any{ip, limit}},
		{"Hosts", `SELECT hostname AS Host, first_run_id AS __first_run,
		 last_changed_run_id AS __last_changed FROM host_ips WHERE ip = ?
		 ORDER BY hostname LIMIT ?`, []any{ip, limit}},
		{"Ports", `SELECT port AS Port, proto AS Proto, state AS State, service AS Service,
		 product AS Product, version AS Version, hostnames AS Hostnames,
		 first_run_id AS __first_run, last_changed_run_id AS __last_changed
		 FROM ports WHERE ip = ? ORDER BY port, proto LIMIT ?`, []any{ip, limit}},
		{"Crawl health", `SELECT c.run_id AS Run,
		 CASE WHEN c.previous_outcome = '' THEN c.run_id ELSE 0 END AS __first_run,
		 CASE WHEN c.previous_outcome <> '' AND c.previous_outcome <> c.outcome
		      THEN c.run_id ELSE 0 END AS __last_changed,
		 COALESCE(r.state, '') AS State,
		 c.previous_outcome AS Previous, c.hosts_total AS Hosts, c.hosts_failed AS Failed,
		 c.hosts_recovered AS Recovered, c.fetch_timeouts AS Timeouts,
		 c.park_events AS Park, c.cooldown_retries AS Retries, c.outcome AS Outcome
		 FROM crawl_health c LEFT JOIN runs r ON r.run_id = c.run_id
		 WHERE c.ip = ? ORDER BY c.run_id DESC LIMIT ?`, []any{ip, limit}},
		{"DNS references", `SELECT owner AS Owner, rtype AS Type, ttl AS TTL,
		 first_run_id AS __first_run, last_changed_run_id AS __last_changed
		 FROM dns WHERE value = ? AND rtype IN ('A','AAAA') ORDER BY owner, rtype LIMIT ?`, []any{ip, limit}},
		{"CVEs", `SELECT cve_id AS CVE, product AS Product, version AS Version, source AS Source,
		 evidence_url AS EvidenceURL, first_run_id AS __first_run,
		 last_changed_run_id AS __last_changed FROM cve_origins
		 WHERE origin_kind = 'ip' AND origin_key = ?
		 ORDER BY cve_id, product, version, source LIMIT ?`, []any{ip, limit}},
	}
	var groups []DetailGroup
	matched := false
	cursor := opts.Cursor
	if opts.Group == "" || cursor < 0 {
		cursor = 0
	}
	for _, item := range specs {
		key := detailGroupKey(item.name)
		if opts.Group != "" && key != opts.Group {
			continue
		}
		matched = true
		total, err := d.queryGroupTotal(ctx, item.query, item.args)
		if err != nil {
			return nil, err
		}
		rows, err := d.queryGroupPage(ctx, item.query, item.args, opts.Limit, cursor)
		if err != nil {
			return nil, err
		}
		if len(rows) == 0 && total == 0 {
			continue
		}
		skipped := detailGroupRemaining(total, cursor, len(rows))
		groups = append(groups, DetailGroup{
			Key: key, Name: item.name, Rows: rows, Total: total,
			Skipped: skipped, Truncated: skipped > 0,
		})
	}
	if opts.Group != "" && !matched {
		return nil, ErrUnknownDetailGroup
	}
	return groups, nil
}

func detailGroupRemaining(total, cursor, returned int) int {
	if cursor < 0 {
		cursor = 0
	}
	remaining := total - cursor - returned
	if remaining < 0 {
		return 0
	}
	return remaining
}

func (d *DB) queryGroupTotal(ctx context.Context, query string, args []any) (int, error) {
	base := strings.TrimSuffix(query, " LIMIT ?")
	baseArgs := args
	if len(baseArgs) > 0 {
		baseArgs = baseArgs[:len(baseArgs)-1]
	}
	var total int
	if err := d.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM (`+base+`)`, baseArgs...).Scan(&total); err != nil {
		return 0, wrap("count detail group", err)
	}
	return total, nil
}

func (d *DB) queryGroupPage(ctx context.Context, query string, args []any, limit, cursor int) ([]GroupRow, error) {
	pageQuery := strings.TrimSuffix(query, " LIMIT ?") + ` LIMIT ? OFFSET ?`
	pageArgs := append([]any(nil), args...)
	if len(pageArgs) > 0 {
		pageArgs = pageArgs[:len(pageArgs)-1]
	}
	if limit <= 0 {
		limit = -1
	}
	if cursor < 0 {
		cursor = 0
	}
	pageArgs = append(pageArgs, limit, cursor)
	return d.queryGroupRows(ctx, pageQuery, pageArgs...)
}

func (d *DB) queryGroupRows(ctx context.Context, query string, args ...any) ([]GroupRow, error) {
	rows, err := d.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, wrap("query detail group", err)
	}
	defer rows.Close()
	columns, err := rows.Columns()
	if err != nil {
		return nil, wrap("detail group columns", err)
	}
	var out []GroupRow
	for rows.Next() {
		values := make([]any, len(columns))
		ptrs := make([]any, len(columns))
		for i := range values {
			ptrs[i] = &values[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			return nil, wrap("scan detail group", err)
		}
		row := GroupRow{Values: map[string]string{}}
		for i, column := range columns {
			text := stringifyValue(values[i])
			switch column {
			case "__first_run":
				if parsed, parseErr := strconv.ParseInt(strings.TrimSpace(text), 10, 64); parseErr == nil {
					row.FirstRunID = parsed
				}
			case "__last_changed":
				if parsed, parseErr := strconv.ParseInt(strings.TrimSpace(text), 10, 64); parseErr == nil {
					row.LastChangedRunID = parsed
				}
			default:
				row.Values[column] = text
				if column == "URL" && row.URL == "" {
					row.URL = text
				}
			}
		}
		out = append(out, row)
	}
	return out, wrap("iterate detail group", rows.Err())
}

// EvidenceCounts is the in-scope evidence count set for Summary.
type EvidenceCounts struct {
	URLs      int
	Endpoints int
	Secrets   int
	Specs     int
	CVEs      int
}

// CountEvidenceInScope counts evidence rows whose hostname is in hostnames
// or, for CVE origins, whose origin key is an in-scope host or IP.
func (d *DB) CountEvidenceInScope(ctx context.Context, hostnames, ips []string) (EvidenceCounts, error) {
	var out EvidenceCounts
	const chunkSize = 500
	for start := 0; start < len(hostnames); start += chunkSize {
		end := start + chunkSize
		if end > len(hostnames) {
			end = len(hostnames)
		}
		chunk := hostnames[start:end]
		placeholders := strings.TrimSuffix(strings.Repeat("?, ", len(chunk)), ", ")
		args := make([]any, 0, len(chunk)*5)
		for i := 0; i < 5; i++ {
			for _, host := range chunk {
				args = append(args, host)
			}
		}
		query := `SELECT
			(SELECT COUNT(*) FROM urls WHERE hostname IN (` + placeholders + `)),
			(SELECT COUNT(*) FROM js_endpoints WHERE hostname IN (` + placeholders + `)),
			(SELECT COUNT(*) FROM js_secrets WHERE hostname IN (` + placeholders + `)),
			(SELECT COUNT(*) FROM specs WHERE hostname IN (` + placeholders + `)),
			(SELECT COUNT(*) FROM cve_origins WHERE origin_kind = 'host' AND origin_key IN (` + placeholders + `))`
		var urls, endpoints, secrets, specs, cves int
		if err := d.db.QueryRowContext(ctx, query, args...).Scan(&urls, &endpoints, &secrets, &specs, &cves); err != nil {
			return out, wrap("count in-scope evidence", err)
		}
		out.URLs += urls
		out.Endpoints += endpoints
		out.Secrets += secrets
		out.Specs += specs
		out.CVEs += cves
	}
	for start := 0; start < len(ips); start += chunkSize {
		end := start + chunkSize
		if end > len(ips) {
			end = len(ips)
		}
		chunk := ips[start:end]
		placeholders := strings.TrimSuffix(strings.Repeat("?, ", len(chunk)), ", ")
		args := make([]any, 0, len(chunk))
		for _, ip := range chunk {
			args = append(args, ip)
		}
		query := `SELECT COUNT(*) FROM cve_origins
			WHERE origin_kind = 'ip' AND origin_key IN (` + placeholders + `)`
		var cves int
		if err := d.db.QueryRowContext(ctx, query, args...).Scan(&cves); err != nil {
			return out, wrap("count in-scope cve origins", err)
		}
		out.CVEs += cves
	}
	return out, nil
}

func stringifyValue(value any) string {
	switch typed := value.(type) {
	case nil:
		return ""
	case []byte:
		return string(typed)
	case string:
		return typed
	default:
		return fmt.Sprint(typed)
	}
}
