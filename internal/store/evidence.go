package store

import (
	"context"
	"net/url"
	"sort"
	"strings"
)

// maxEvidenceScanRows bounds the scan-list reads behind the derived
// queries (Grammar, APIVersions): aggregation over the full evidence
// set is bounded by the same cap every list view applies.
const maxEvidenceScanRows = 100000

// Spec is one API specification or documentation surface row.
type Spec struct {
	Hostname    string
	URL         string
	Kind        string
	Format      string
	SpecVersion string
	APIVersion  string
	StatusCode  int
	Title       string
	RouteCount  int
	ServerCount int
}

// UpsertSpec writes one spec row. first_run_id is set on insert only.
func (d *DB) UpsertSpec(ctx context.Context, spec Spec, runID int64) error {
	_, err := d.db.ExecContext(ctx,
		`INSERT INTO specs (hostname, url, kind, format, spec_version, api_version,
		                    status_code, title, route_count, server_count, first_run_id)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT (url) DO UPDATE SET
		   hostname = excluded.hostname, kind = excluded.kind,
		   format = excluded.format, spec_version = excluded.spec_version,
		   api_version = excluded.api_version, status_code = excluded.status_code,
		   title = excluded.title, route_count = excluded.route_count,
		   server_count = excluded.server_count`,
		spec.Hostname, spec.URL, spec.Kind, spec.Format, spec.SpecVersion,
		spec.APIVersion, spec.StatusCode, spec.Title, spec.RouteCount,
		spec.ServerCount, runID)
	return wrap("upsert spec", err)
}

// ListSpecs returns spec rows (query filters on hostname or URL).
func (d *DB) ListSpecs(ctx context.Context, query string, limit int) ([]Spec, error) {
	sqlQuery := `SELECT hostname, url, kind, format, spec_version, api_version,
	                    status_code, title, route_count, server_count FROM specs`
	args := []any{}
	if query != "" {
		sqlQuery += ` WHERE hostname LIKE ? ESCAPE '\' OR url LIKE ? ESCAPE '\'`
		args = append(args, "%"+escapeLike(query)+"%", "%"+escapeLike(query)+"%")
	}
	sqlQuery += ` ORDER BY hostname, url LIMIT ?`
	args = append(args, limit)
	rows, err := d.db.QueryContext(ctx, sqlQuery, args...)
	if err != nil {
		return nil, wrap("list specs", err)
	}
	defer rows.Close()
	var out []Spec
	for rows.Next() {
		var row Spec
		if err := rows.Scan(&row.Hostname, &row.URL, &row.Kind, &row.Format,
			&row.SpecVersion, &row.APIVersion, &row.StatusCode, &row.Title,
			&row.RouteCount, &row.ServerCount); err != nil {
			return nil, wrap("scan spec", err)
		}
		out = append(out, row)
	}
	return out, wrap("iterate specs", rows.Err())
}

// SpecRoute is one route x method row extracted from a spec.
type SpecRoute struct {
	SpecURL string
	Route   string
	Method  string
	Params  string
	Auth    string
}

// UpsertSpecRoute writes one spec route row.
func (d *DB) UpsertSpecRoute(ctx context.Context, route SpecRoute, runID int64) error {
	_, err := d.db.ExecContext(ctx,
		`INSERT INTO spec_routes (spec_url, route, method, params, auth, first_run_id)
		 VALUES (?, ?, ?, ?, ?, ?)
		 ON CONFLICT (spec_url, route, method) DO UPDATE SET
		   params = excluded.params, auth = excluded.auth`,
		route.SpecURL, route.Route, route.Method, route.Params, route.Auth, runID)
	return wrap("upsert spec route", err)
}

// ListSpecRoutes returns spec route rows (query filters on route or spec URL).
func (d *DB) ListSpecRoutes(ctx context.Context, query string, limit int) ([]SpecRoute, error) {
	sqlQuery := `SELECT spec_url, route, method, params, auth FROM spec_routes`
	args := []any{}
	if query != "" {
		sqlQuery += ` WHERE route LIKE ? ESCAPE '\' OR spec_url LIKE ? ESCAPE '\'`
		args = append(args, "%"+escapeLike(query)+"%", "%"+escapeLike(query)+"%")
	}
	sqlQuery += ` ORDER BY spec_url, route, method LIMIT ?`
	args = append(args, limit)
	rows, err := d.db.QueryContext(ctx, sqlQuery, args...)
	if err != nil {
		return nil, wrap("list spec routes", err)
	}
	defer rows.Close()
	var out []SpecRoute
	for rows.Next() {
		var row SpecRoute
		if err := rows.Scan(&row.SpecURL, &row.Route, &row.Method, &row.Params, &row.Auth); err != nil {
			return nil, wrap("scan spec route", err)
		}
		out = append(out, row)
	}
	return out, wrap("iterate spec routes", rows.Err())
}

// PageHeader is one stored response header.
type PageHeader struct {
	URL      string
	Hostname string
	Name     string
	Value    string
}

// UpsertPageHeader writes one response header row.
func (d *DB) UpsertPageHeader(ctx context.Context, header PageHeader, runID int64) error {
	_, err := d.db.ExecContext(ctx,
		`INSERT INTO page_headers (url, hostname, name, value, first_run_id)
		 VALUES (?, ?, ?, ?, ?)
		 ON CONFLICT (url, name) DO UPDATE SET
		   hostname = excluded.hostname, value = excluded.value`,
		header.URL, header.Hostname, header.Name, header.Value, runID)
	return wrap("upsert page header", err)
}

// ListPageHeaders returns response header rows.
func (d *DB) ListPageHeaders(ctx context.Context, query string, limit int) ([]PageHeader, error) {
	sqlQuery := `SELECT url, hostname, name, value FROM page_headers`
	args := []any{}
	if query != "" {
		sqlQuery += ` WHERE hostname LIKE ? ESCAPE '\' OR name LIKE ? ESCAPE '\'`
		args = append(args, "%"+escapeLike(query)+"%", "%"+escapeLike(query)+"%")
	}
	sqlQuery += ` ORDER BY url, name LIMIT ?`
	args = append(args, limit)
	rows, err := d.db.QueryContext(ctx, sqlQuery, args...)
	if err != nil {
		return nil, wrap("list page headers", err)
	}
	defer rows.Close()
	var out []PageHeader
	for rows.Next() {
		var row PageHeader
		if err := rows.Scan(&row.URL, &row.Hostname, &row.Name, &row.Value); err != nil {
			return nil, wrap("scan page header", err)
		}
		out = append(out, row)
	}
	return out, wrap("iterate page headers", rows.Err())
}

// PageCookie is one stored cookie attribute row; the value is never stored.
type PageCookie struct {
	URL      string
	Hostname string
	Name     string
	HTTPOnly bool
	Secure   bool
	SameSite string
	Path     string
	Domain   string
	MaxAge   int
}

// UpsertPageCookie writes one cookie attribute row.
func (d *DB) UpsertPageCookie(ctx context.Context, cookie PageCookie, runID int64) error {
	_, err := d.db.ExecContext(ctx,
		`INSERT INTO page_cookies (url, hostname, name, http_only, secure, same_site,
		                           path, domain, max_age, first_run_id)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT (url, name, path, domain) DO UPDATE SET
		   hostname = excluded.hostname, http_only = excluded.http_only,
		   secure = excluded.secure, same_site = excluded.same_site,
		   max_age = excluded.max_age`,
		cookie.URL, cookie.Hostname, cookie.Name, boolToInt(cookie.HTTPOnly),
		boolToInt(cookie.Secure), cookie.SameSite, cookie.Path, cookie.Domain,
		cookie.MaxAge, runID)
	return wrap("upsert page cookie", err)
}

// ListPageCookies returns cookie attribute rows.
func (d *DB) ListPageCookies(ctx context.Context, query string, limit int) ([]PageCookie, error) {
	sqlQuery := `SELECT url, hostname, name, http_only, secure, same_site, path, domain, max_age
	          FROM page_cookies`
	args := []any{}
	if query != "" {
		sqlQuery += ` WHERE hostname LIKE ? ESCAPE '\' OR name LIKE ? ESCAPE '\'`
		args = append(args, "%"+escapeLike(query)+"%", "%"+escapeLike(query)+"%")
	}
	sqlQuery += ` ORDER BY url, name, path LIMIT ?`
	args = append(args, limit)
	rows, err := d.db.QueryContext(ctx, sqlQuery, args...)
	if err != nil {
		return nil, wrap("list page cookies", err)
	}
	defer rows.Close()
	var out []PageCookie
	for rows.Next() {
		var row PageCookie
		var httpOnly, secure int
		if err := rows.Scan(&row.URL, &row.Hostname, &row.Name, &httpOnly,
			&secure, &row.SameSite, &row.Path, &row.Domain, &row.MaxAge); err != nil {
			return nil, wrap("scan page cookie", err)
		}
		row.HTTPOnly = httpOnly == 1
		row.Secure = secure == 1
		out = append(out, row)
	}
	return out, wrap("iterate page cookies", rows.Err())
}

// PageParam is one parameter name observation.
type PageParam struct {
	Name      string
	Location  string
	Hostname  string
	SourceURL string
}

// UpsertParam writes one parameter observation.
func (d *DB) UpsertParam(ctx context.Context, param PageParam, runID int64) error {
	_, err := d.db.ExecContext(ctx,
		`INSERT INTO params (name, location, hostname, source_url, first_run_id)
		 VALUES (?, ?, ?, ?, ?)
		 ON CONFLICT (name, location, source_url) DO UPDATE SET hostname = excluded.hostname`,
		param.Name, param.Location, param.Hostname, param.SourceURL, runID)
	return wrap("upsert param", err)
}

// ListParams returns parameter rows.
func (d *DB) ListParams(ctx context.Context, query string, limit int) ([]PageParam, error) {
	sqlQuery := `SELECT name, location, hostname, source_url FROM params`
	args := []any{}
	if query != "" {
		sqlQuery += ` WHERE name LIKE ? ESCAPE '\' OR hostname LIKE ? ESCAPE '\'`
		args = append(args, "%"+escapeLike(query)+"%", "%"+escapeLike(query)+"%")
	}
	sqlQuery += ` ORDER BY name, location, source_url LIMIT ?`
	args = append(args, limit)
	rows, err := d.db.QueryContext(ctx, sqlQuery, args...)
	if err != nil {
		return nil, wrap("list params", err)
	}
	defer rows.Close()
	var out []PageParam
	for rows.Next() {
		var row PageParam
		if err := rows.Scan(&row.Name, &row.Location, &row.Hostname, &row.SourceURL); err != nil {
			return nil, wrap("scan param", err)
		}
		out = append(out, row)
	}
	return out, wrap("iterate params", rows.Err())
}

// PageIDShape is one observed ID shape.
type PageIDShape struct {
	Shape     string
	Prefix    string
	Hostname  string
	SourceURL string
}

// UpsertIDShape writes one ID shape observation.
func (d *DB) UpsertIDShape(ctx context.Context, shape PageIDShape, runID int64) error {
	_, err := d.db.ExecContext(ctx,
		`INSERT INTO id_shapes (shape, prefix, hostname, source_url, first_run_id)
		 VALUES (?, ?, ?, ?, ?)
		 ON CONFLICT (shape, prefix, source_url) DO UPDATE SET hostname = excluded.hostname`,
		shape.Shape, shape.Prefix, shape.Hostname, shape.SourceURL, runID)
	return wrap("upsert id shape", err)
}

// ListIDShapes returns ID shape rows.
func (d *DB) ListIDShapes(ctx context.Context, query string, limit int) ([]PageIDShape, error) {
	sqlQuery := `SELECT shape, prefix, hostname, source_url FROM id_shapes`
	args := []any{}
	if query != "" {
		sqlQuery += ` WHERE shape LIKE ? ESCAPE '\' OR hostname LIKE ? ESCAPE '\'`
		args = append(args, "%"+escapeLike(query)+"%", "%"+escapeLike(query)+"%")
	}
	sqlQuery += ` ORDER BY shape, prefix, source_url LIMIT ?`
	args = append(args, limit)
	rows, err := d.db.QueryContext(ctx, sqlQuery, args...)
	if err != nil {
		return nil, wrap("list id shapes", err)
	}
	defer rows.Close()
	var out []PageIDShape
	for rows.Next() {
		var row PageIDShape
		if err := rows.Scan(&row.Shape, &row.Prefix, &row.Hostname, &row.SourceURL); err != nil {
			return nil, wrap("scan id shape", err)
		}
		out = append(out, row)
	}
	return out, wrap("iterate id shapes", rows.Err())
}

// HostTagRow is one semantic host tag row.
type HostTagRow struct {
	Hostname string
	Tag      string
	Source   string
}

// UpsertHostTag writes one host tag row.
func (d *DB) UpsertHostTag(ctx context.Context, row HostTagRow, runID int64) error {
	_, err := d.db.ExecContext(ctx,
		`INSERT INTO host_tags (hostname, tag, source, first_run_id)
		 VALUES (?, ?, ?, ?)
		 ON CONFLICT (hostname, tag, source) DO NOTHING`,
		row.Hostname, row.Tag, row.Source, runID)
	return wrap("upsert host tag", err)
}

// ReplaceHostTags replaces the derived host tag set with rows from the
// current run in one transaction. Existing rows keep their original
// first_run_id so delta reporting does not re-report them; tags that
// disappeared from the evidence are removed.
func (d *DB) ReplaceHostTags(ctx context.Context, rows []HostTagRow, runID int64) error {
	tx, err := d.db.BeginTx(ctx, nil)
	if err != nil {
		return wrap("begin host tags", err)
	}
	defer func() { _ = tx.Rollback() }()
	firstRuns := map[HostTagRow]int64{}
	existing, err := tx.QueryContext(ctx,
		`SELECT hostname, tag, source, first_run_id FROM host_tags`)
	if err != nil {
		return wrap("read host tags", err)
	}
	for existing.Next() {
		var row HostTagRow
		var first int64
		if err := existing.Scan(&row.Hostname, &row.Tag, &row.Source, &first); err != nil {
			_ = existing.Close()
			return wrap("scan host tag", err)
		}
		firstRuns[row] = first
	}
	if err := existing.Err(); err != nil {
		_ = existing.Close()
		return wrap("iterate host tags", err)
	}
	if err := existing.Close(); err != nil {
		return wrap("close host tag rows", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM host_tags`); err != nil {
		return wrap("clear host tags", err)
	}
	seen := map[HostTagRow]bool{}
	for _, row := range rows {
		if seen[row] {
			continue
		}
		seen[row] = true
		first := runID
		if prior, ok := firstRuns[row]; ok {
			first = prior
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO host_tags (hostname, tag, source, first_run_id)
			 VALUES (?, ?, ?, ?)`,
			row.Hostname, row.Tag, row.Source, first); err != nil {
			return wrap("insert host tag", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return wrap("commit host tags", err)
	}
	return nil
}

// ListHostTags returns host tag rows.
func (d *DB) ListHostTags(ctx context.Context, query string, limit int) ([]HostTagRow, error) {
	sqlQuery := `SELECT hostname, tag, source FROM host_tags`
	args := []any{}
	if query != "" {
		sqlQuery += ` WHERE hostname LIKE ? ESCAPE '\' OR tag LIKE ? ESCAPE '\'`
		args = append(args, "%"+escapeLike(query)+"%", "%"+escapeLike(query)+"%")
	}
	sqlQuery += ` ORDER BY hostname, tag, source LIMIT ?`
	args = append(args, limit)
	rows, err := d.db.QueryContext(ctx, sqlQuery, args...)
	if err != nil {
		return nil, wrap("list host tags", err)
	}
	defer rows.Close()
	var out []HostTagRow
	for rows.Next() {
		var row HostTagRow
		if err := rows.Scan(&row.Hostname, &row.Tag, &row.Source); err != nil {
			return nil, wrap("scan host tag", err)
		}
		out = append(out, row)
	}
	return out, wrap("iterate host tags", rows.Err())
}

// AuthHeaderRow is one bundle-mined custom auth header name.
type AuthHeaderRow struct {
	Name      string
	BundleURL string
	Hostname  string
}

// UpsertAuthHeader writes one auth header row.
func (d *DB) UpsertAuthHeader(ctx context.Context, row AuthHeaderRow, runID int64) error {
	_, err := d.db.ExecContext(ctx,
		`INSERT INTO auth_headers (name, bundle_url, hostname, first_run_id)
		 VALUES (?, ?, ?, ?)
		 ON CONFLICT (name, bundle_url) DO UPDATE SET hostname = excluded.hostname`,
		row.Name, row.BundleURL, row.Hostname, runID)
	return wrap("upsert auth header", err)
}

// ListAuthHeaders returns auth header rows.
func (d *DB) ListAuthHeaders(ctx context.Context, query string, limit int) ([]AuthHeaderRow, error) {
	sqlQuery := `SELECT name, bundle_url, hostname FROM auth_headers`
	args := []any{}
	if query != "" {
		sqlQuery += ` WHERE name LIKE ? ESCAPE '\' OR hostname LIKE ? ESCAPE '\'`
		args = append(args, "%"+escapeLike(query)+"%", "%"+escapeLike(query)+"%")
	}
	sqlQuery += ` ORDER BY name, bundle_url LIMIT ?`
	args = append(args, limit)
	rows, err := d.db.QueryContext(ctx, sqlQuery, args...)
	if err != nil {
		return nil, wrap("list auth headers", err)
	}
	defer rows.Close()
	var out []AuthHeaderRow
	for rows.Next() {
		var row AuthHeaderRow
		if err := rows.Scan(&row.Name, &row.BundleURL, &row.Hostname); err != nil {
			return nil, wrap("scan auth header", err)
		}
		out = append(out, row)
	}
	return out, wrap("iterate auth headers", rows.Err())
}

// SinkRow is one dangerous receiver matched in a bundle AST.
type SinkRow struct {
	BundleURL string
	Name      string
	Receiver  string
	Preview   string
	Offset    int
	Hostname  string
}

// UpsertSink writes one sink row. first_run_id is set on insert only.
func (d *DB) UpsertSink(ctx context.Context, row SinkRow, runID int64) error {
	_, err := d.db.ExecContext(ctx,
		`INSERT INTO sinks (bundle_url, name, receiver, preview, offset, hostname, first_run_id)
		 VALUES (?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT (bundle_url, name, offset) DO UPDATE SET
		   receiver = excluded.receiver, preview = excluded.preview,
		   hostname = excluded.hostname`,
		row.BundleURL, row.Name, row.Receiver, row.Preview, row.Offset,
		row.Hostname, runID)
	return wrap("upsert sink", err)
}

// ListSinks returns sink rows (query filters on hostname or name).
func (d *DB) ListSinks(ctx context.Context, query string, limit int) ([]SinkRow, error) {
	sqlQuery := `SELECT bundle_url, name, receiver, preview, offset, hostname FROM sinks`
	args := []any{}
	if query != "" {
		sqlQuery += ` WHERE hostname LIKE ? ESCAPE '\' OR name LIKE ? ESCAPE '\'`
		args = append(args, "%"+escapeLike(query)+"%", "%"+escapeLike(query)+"%")
	}
	sqlQuery += ` ORDER BY bundle_url, offset LIMIT ?`
	args = append(args, limit)
	rows, err := d.db.QueryContext(ctx, sqlQuery, args...)
	if err != nil {
		return nil, wrap("list sinks", err)
	}
	defer rows.Close()
	var out []SinkRow
	for rows.Next() {
		var row SinkRow
		if err := rows.Scan(&row.BundleURL, &row.Name, &row.Receiver,
			&row.Preview, &row.Offset, &row.Hostname); err != nil {
			return nil, wrap("scan sink", err)
		}
		out = append(out, row)
	}
	return out, wrap("iterate sinks", rows.Err())
}

// CatRow is one cat sighting per page: the pattern name and how many
// times it matched.
type CatRow struct {
	URL      string
	Name     string
	Count    int
	Hostname string
}

// UpsertCat records one cat sighting, accumulating the match count.
// first_run_id is set on insert only.
func (d *DB) UpsertCat(ctx context.Context, row CatRow, runID int64) error {
	_, err := d.db.ExecContext(ctx,
		`INSERT INTO cats (url, name, count, hostname, first_run_id)
		 VALUES (?, ?, ?, ?, ?)
		 ON CONFLICT (url, name) DO UPDATE SET
		   count = cats.count + excluded.count, hostname = excluded.hostname`,
		row.URL, row.Name, row.Count, row.Hostname, runID)
	return wrap("upsert cat", err)
}

// ListCats returns cat rows (query filters on hostname or name).
func (d *DB) ListCats(ctx context.Context, query string, limit int) ([]CatRow, error) {
	sqlQuery := `SELECT url, name, count, hostname FROM cats`
	args := []any{}
	if query != "" {
		sqlQuery += ` WHERE hostname LIKE ? ESCAPE '\' OR name LIKE ? ESCAPE '\'`
		args = append(args, "%"+escapeLike(query)+"%", "%"+escapeLike(query)+"%")
	}
	sqlQuery += ` ORDER BY count DESC, url LIMIT ?`
	args = append(args, limit)
	rows, err := d.db.QueryContext(ctx, sqlQuery, args...)
	if err != nil {
		return nil, wrap("list cats", err)
	}
	defer rows.Close()
	var out []CatRow
	for rows.Next() {
		var row CatRow
		if err := rows.Scan(&row.URL, &row.Name, &row.Count, &row.Hostname); err != nil {
			return nil, wrap("scan cat", err)
		}
		out = append(out, row)
	}
	return out, wrap("iterate cats", rows.Err())
}

// ResolutionRow is one host DNS resolution partition row.
type ResolutionRow struct {
	Hostname string
	Status   string
	IPs      []string
}

// ListResolution returns resolution rows, optionally filtered by status or host.
func (d *DB) ListResolution(ctx context.Context, query string, limit int) ([]ResolutionRow, error) {
	sqlQuery := `SELECT hostname, resolution, ips FROM subdomains WHERE resolution <> ''`
	args := []any{}
	if query != "" {
		sqlQuery += ` AND (hostname LIKE ? ESCAPE '\' OR resolution LIKE ? ESCAPE '\')`
		args = append(args, "%"+escapeLike(query)+"%", "%"+escapeLike(query)+"%")
	}
	sqlQuery += ` ORDER BY hostname LIMIT ?`
	args = append(args, limit)
	rows, err := d.db.QueryContext(ctx, sqlQuery, args...)
	if err != nil {
		return nil, wrap("list resolution", err)
	}
	defer rows.Close()
	var out []ResolutionRow
	for rows.Next() {
		var row ResolutionRow
		var ips string
		if err := rows.Scan(&row.Hostname, &row.Status, &ips); err != nil {
			return nil, wrap("scan resolution", err)
		}
		row.IPs = splitPack(ips)
		out = append(out, row)
	}
	return out, wrap("iterate resolution", rows.Err())
}

// APIVersionRow is one host/version-prefix observation derived from endpoints and routes.
type APIVersionRow struct {
	Hostname string
	Version  string
	Count    int
}

// segmentVersion returns the version-shaped path segment of /vN or
// /api/(vN|beta|alpha|internal), empty when none is present.
func segmentVersion(path string) string {
	segments := strings.Split(strings.Trim(path, "/"), "/")
	for i, seg := range segments {
		lower := strings.ToLower(seg)
		if strings.HasPrefix(lower, "v") && len(lower) > 1 && isDigits(lower[1:]) {
			return lower
		}
		if lower == "api" && i+1 < len(segments) {
			next := strings.ToLower(segments[i+1])
			if strings.HasPrefix(next, "v") && len(next) > 1 && isDigits(next[1:]) {
				return next
			}
			switch next {
			case "beta", "alpha", "internal":
				return next
			}
		}
	}
	return ""
}

func isDigits(value string) bool {
	for _, r := range value {
		if r < '0' || r > '9' {
			return false
		}
	}
	return len(value) > 0
}

// APIVersions aggregates version-prefixed path segments per host.
func (d *DB) APIVersions(ctx context.Context, scanLimit int) ([]APIVersionRow, bool, error) {
	if scanLimit <= 0 {
		scanLimit = maxEvidenceScanRows
	}
	truncated := false
	counts := map[string]map[string]int{}
	add := func(host, path string) {
		host = strings.ToLower(strings.TrimSpace(host))
		if host == "" {
			return
		}
		version := segmentVersion(path)
		if version == "" {
			return
		}
		if counts[host] == nil {
			counts[host] = map[string]int{}
		}
		counts[host][version]++
	}
	endpoints, err := d.ListEndpoints(ctx, "", scanLimit)
	if err != nil {
		return nil, false, err
	}
	if len(endpoints) >= scanLimit {
		truncated = true
	}
	for _, endpoint := range endpoints {
		host := ""
		path := endpoint.Endpoint
		if parsed, parseErr := url.Parse(endpoint.Endpoint); parseErr == nil && parsed.Host != "" {
			host = parsed.Hostname()
			path = parsed.Path
		} else {
			host = urlHost(endpoint.BundleURL)
		}
		add(host, path)
	}
	routes, err := d.ListRoutes(ctx, scanLimit)
	if err != nil {
		return nil, false, err
	}
	if len(routes) >= scanLimit {
		truncated = true
	}
	for _, route := range routes {
		add(urlHost(route.BundleURL), route.Route)
	}
	var out []APIVersionRow
	for host, versions := range counts {
		for version, count := range versions {
			out = append(out, APIVersionRow{Hostname: host, Version: version, Count: count})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Hostname != out[j].Hostname {
			return out[i].Hostname < out[j].Hostname
		}
		return out[i].Version < out[j].Version
	})
	return out, truncated, nil
}

func urlHost(raw string) string {
	parsed, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return parsed.Hostname()
}

// CountRow is one grammar aggregation row.
type CountRow struct {
	Key   string
	Count int
}

// GrammarID is one observed ID shape aggregation row.
type GrammarID struct {
	Shape  string
	Prefix string
	Count  int
}

// Grammar is the derived naming and parameter grammar summary.
type Grammar struct {
	HostTokens   []CountRow
	PathPrefixes []CountRow
	Params       []CountRow
	IDShapes     []GrammarID
}

// Grammar aggregates local host tokens, path prefixes, parameter names, and ID shapes.
func (d *DB) Grammar(ctx context.Context, domain string, scanLimit int) (Grammar, bool, error) {
	if scanLimit <= 0 {
		scanLimit = maxEvidenceScanRows
	}
	truncated := false
	grammar := Grammar{}
	subdomains, err := d.ListSubdomains(ctx, "", scanLimit)
	if err != nil {
		return grammar, false, err
	}
	if len(subdomains) >= scanLimit {
		truncated = true
	}
	suffix := "." + strings.ToLower(strings.TrimSpace(domain))
	hostTokens := map[string]int{}
	for _, row := range subdomains {
		host := strings.ToLower(row.Hostname)
		if domain != "" {
			host = strings.TrimSuffix(host, suffix)
			if host == strings.ToLower(strings.TrimSpace(domain)) {
				continue
			}
		}
		for _, label := range strings.Split(host, ".") {
			for _, token := range strings.Split(label, "-") {
				if token != "" {
					hostTokens[token]++
				}
			}
		}
	}
	grammar.HostTokens = sortedCounts(hostTokens)

	pathPrefixes := map[string]int{}
	endpoints, err := d.ListEndpoints(ctx, "", scanLimit)
	if err != nil {
		return grammar, false, err
	}
	if len(endpoints) >= scanLimit {
		truncated = true
	}
	collectPrefix := func(path string) {
		segments := strings.Split(strings.Trim(path, "/"), "/")
		if len(segments) == 0 || segments[0] == "" {
			return
		}
		prefix := "/" + segments[0]
		if len(segments) > 1 && segments[1] != "" {
			prefix += "/" + segments[1]
		}
		pathPrefixes[prefix]++
	}
	for _, endpoint := range endpoints {
		path := endpoint.Endpoint
		if parsed, parseErr := url.Parse(endpoint.Endpoint); parseErr == nil && parsed.Host != "" {
			path = parsed.Path
		}
		collectPrefix(path)
	}
	routes, err := d.ListRoutes(ctx, scanLimit)
	if err != nil {
		return grammar, false, err
	}
	if len(routes) >= scanLimit {
		truncated = true
	}
	for _, route := range routes {
		collectPrefix(route.Route)
	}
	grammar.PathPrefixes = sortedCounts(pathPrefixes)

	params, err := d.ListParams(ctx, "", scanLimit)
	if err != nil {
		return grammar, false, err
	}
	if len(params) >= scanLimit {
		truncated = true
	}
	paramCounts := map[string]int{}
	for _, param := range params {
		paramCounts[param.Name]++
	}
	grammar.Params = sortedCounts(paramCounts)

	shapes, err := d.ListIDShapes(ctx, "", scanLimit)
	if err != nil {
		return grammar, false, err
	}
	if len(shapes) >= scanLimit {
		truncated = true
	}
	shapeCounts := map[string]int{}
	shapePrefix := map[string]string{}
	for _, shape := range shapes {
		key := shape.Shape + "\x00" + shape.Prefix
		shapeCounts[key]++
		shapePrefix[key] = shape.Prefix
	}
	for key, count := range shapeCounts {
		parts := strings.SplitN(key, "\x00", 2)
		grammar.IDShapes = append(grammar.IDShapes, GrammarID{
			Shape: parts[0], Prefix: shapePrefix[key], Count: count,
		})
	}
	sort.Slice(grammar.IDShapes, func(i, j int) bool {
		if grammar.IDShapes[i].Shape != grammar.IDShapes[j].Shape {
			return grammar.IDShapes[i].Shape < grammar.IDShapes[j].Shape
		}
		return grammar.IDShapes[i].Prefix < grammar.IDShapes[j].Prefix
	})
	return grammar, truncated, nil
}

func sortedCounts(counts map[string]int) []CountRow {
	rows := make([]CountRow, 0, len(counts))
	for key, count := range counts {
		rows = append(rows, CountRow{Key: key, Count: count})
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].Count != rows[j].Count {
			return rows[i].Count > rows[j].Count
		}
		return rows[i].Key < rows[j].Key
	})
	return rows
}
