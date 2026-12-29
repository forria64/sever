package store

import (
	"context"
	"net/url"
	"strings"
)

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
		                    status_code, title, route_count, server_count,
		                    first_run_id, last_changed_run_id)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT (url) DO UPDATE SET
		   hostname = excluded.hostname, kind = excluded.kind,
		   format = excluded.format, spec_version = excluded.spec_version,
		   api_version = excluded.api_version, status_code = excluded.status_code,
		   title = excluded.title, route_count = excluded.route_count,
		   server_count = excluded.server_count,
		   last_changed_run_id = CASE WHEN specs.hostname IS NOT excluded.hostname
		     OR specs.kind IS NOT excluded.kind
		     OR specs.format IS NOT excluded.format
		     OR specs.spec_version IS NOT excluded.spec_version
		     OR specs.api_version IS NOT excluded.api_version
		     OR specs.status_code IS NOT excluded.status_code
		     OR specs.title IS NOT excluded.title
		     OR specs.route_count IS NOT excluded.route_count
		     OR specs.server_count IS NOT excluded.server_count
		     THEN excluded.last_changed_run_id ELSE specs.last_changed_run_id END`,
		spec.Hostname, spec.URL, spec.Kind, spec.Format, spec.SpecVersion,
		spec.APIVersion, spec.StatusCode, spec.Title, spec.RouteCount,
		spec.ServerCount, runID, runID)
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
	host := urlHost(route.SpecURL)
	_, err := d.db.ExecContext(ctx,
		`INSERT INTO spec_routes (spec_url, hostname, route, method, params, auth,
		                          first_run_id, last_changed_run_id)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT (spec_url, route, method) DO UPDATE SET
		   hostname = excluded.hostname,
		   params = excluded.params, auth = excluded.auth,
		   last_changed_run_id = CASE WHEN spec_routes.hostname IS NOT excluded.hostname
		     OR spec_routes.params IS NOT excluded.params
		     OR spec_routes.auth IS NOT excluded.auth
		     THEN excluded.last_changed_run_id ELSE spec_routes.last_changed_run_id END`,
		route.SpecURL, host, route.Route, route.Method, route.Params, route.Auth, runID, runID)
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
	return upsertPageHeader(ctx, d.db, header, runID)
}

func upsertPageHeader(ctx context.Context, exec sqlExecer, header PageHeader, runID int64) error {
	if header.Hostname == "" {
		header.Hostname = urlHost(header.URL)
	}
	_, err := exec.ExecContext(ctx,
		`INSERT INTO page_headers (url, hostname, name, value, first_run_id, last_changed_run_id)
		 VALUES (?, ?, ?, ?, ?, ?)
		 ON CONFLICT (url, name) DO UPDATE SET
		   hostname = excluded.hostname, value = excluded.value,
		   last_changed_run_id = CASE WHEN page_headers.hostname IS NOT excluded.hostname
		     OR page_headers.value IS NOT excluded.value
		     THEN excluded.last_changed_run_id ELSE page_headers.last_changed_run_id END`,
		header.URL, header.Hostname, header.Name, header.Value, runID, runID)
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
	return upsertPageCookie(ctx, d.db, cookie, runID)
}

func upsertPageCookie(ctx context.Context, exec sqlExecer, cookie PageCookie, runID int64) error {
	if cookie.Hostname == "" {
		cookie.Hostname = urlHost(cookie.URL)
	}
	_, err := exec.ExecContext(ctx,
		`INSERT INTO page_cookies (url, hostname, name, http_only, secure, same_site,
		                           path, domain, max_age, first_run_id, last_changed_run_id)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT (url, name, path, domain) DO UPDATE SET
		   hostname = excluded.hostname, http_only = excluded.http_only,
		   secure = excluded.secure, same_site = excluded.same_site,
		   max_age = excluded.max_age,
		   last_changed_run_id = CASE WHEN page_cookies.hostname IS NOT excluded.hostname
		     OR page_cookies.http_only IS NOT excluded.http_only
		     OR page_cookies.secure IS NOT excluded.secure
		     OR page_cookies.same_site IS NOT excluded.same_site
		     OR page_cookies.max_age IS NOT excluded.max_age
		     THEN excluded.last_changed_run_id ELSE page_cookies.last_changed_run_id END`,
		cookie.URL, cookie.Hostname, cookie.Name, boolToInt(cookie.HTTPOnly),
		boolToInt(cookie.Secure), cookie.SameSite, cookie.Path, cookie.Domain,
		cookie.MaxAge, runID, runID)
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
	return upsertParam(ctx, d.db, param, runID)
}

func upsertParam(ctx context.Context, exec sqlExecer, param PageParam, runID int64) error {
	if param.Hostname == "" {
		param.Hostname = urlHost(param.SourceURL)
	}
	_, err := exec.ExecContext(ctx,
		`INSERT INTO params (name, location, hostname, source_url, first_run_id, last_changed_run_id)
		 VALUES (?, ?, ?, ?, ?, ?)
		 ON CONFLICT (name, location, source_url) DO UPDATE SET
		   hostname = excluded.hostname,
		   last_changed_run_id = CASE WHEN params.hostname IS NOT excluded.hostname
		     THEN excluded.last_changed_run_id ELSE params.last_changed_run_id END`,
		param.Name, param.Location, param.Hostname, param.SourceURL, runID, runID)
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
	return upsertIDShape(ctx, d.db, shape, runID)
}

func upsertIDShape(ctx context.Context, exec sqlExecer, shape PageIDShape, runID int64) error {
	if shape.Hostname == "" {
		shape.Hostname = urlHost(shape.SourceURL)
	}
	_, err := exec.ExecContext(ctx,
		`INSERT INTO id_shapes (shape, prefix, hostname, source_url, first_run_id, last_changed_run_id)
		 VALUES (?, ?, ?, ?, ?, ?)
		 ON CONFLICT (shape, prefix, source_url) DO UPDATE SET
		   hostname = excluded.hostname,
		   last_changed_run_id = CASE WHEN id_shapes.hostname IS NOT excluded.hostname
		     THEN excluded.last_changed_run_id ELSE id_shapes.last_changed_run_id END`,
		shape.Shape, shape.Prefix, shape.Hostname, shape.SourceURL, runID, runID)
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
		`INSERT INTO host_tags (hostname, tag, source, first_run_id, last_changed_run_id)
		 VALUES (?, ?, ?, ?, ?)
		 ON CONFLICT (hostname, tag, source) DO NOTHING`,
		row.Hostname, row.Tag, row.Source, runID, runID)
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
	type tagStamp struct{ first, last int64 }
	stamps := map[HostTagRow]tagStamp{}
	existing, err := tx.QueryContext(ctx,
		`SELECT hostname, tag, source, first_run_id, last_changed_run_id FROM host_tags`)
	if err != nil {
		return wrap("read host tags", err)
	}
	for existing.Next() {
		var row HostTagRow
		var stamp tagStamp
		if err := existing.Scan(&row.Hostname, &row.Tag, &row.Source, &stamp.first, &stamp.last); err != nil {
			_ = existing.Close()
			return wrap("scan host tag", err)
		}
		stamps[row] = stamp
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
		last := runID
		if prior, ok := stamps[row]; ok {
			first = prior.first
			last = prior.last
			if last == 0 {
				last = first
			}
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO host_tags (hostname, tag, source, first_run_id, last_changed_run_id)
			 VALUES (?, ?, ?, ?, ?)`,
			row.Hostname, row.Tag, row.Source, first, last); err != nil {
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
	if row.Hostname == "" {
		row.Hostname = urlHost(row.BundleURL)
	}
	_, err := d.db.ExecContext(ctx,
		`INSERT INTO auth_headers (name, bundle_url, hostname, first_run_id, last_changed_run_id)
		 VALUES (?, ?, ?, ?, ?)
		 ON CONFLICT (name, bundle_url) DO UPDATE SET
		   hostname = excluded.hostname,
		   last_changed_run_id = CASE WHEN auth_headers.hostname IS NOT excluded.hostname
		     THEN excluded.last_changed_run_id ELSE auth_headers.last_changed_run_id END`,
		row.Name, row.BundleURL, row.Hostname, runID, runID)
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
	if row.Hostname == "" {
		row.Hostname = urlHost(row.BundleURL)
	}
	_, err := d.db.ExecContext(ctx,
		`INSERT INTO sinks (bundle_url, name, receiver, preview, offset, hostname, first_run_id, last_changed_run_id)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT (bundle_url, name, offset) DO UPDATE SET
		   receiver = excluded.receiver, preview = excluded.preview,
		   hostname = excluded.hostname,
		   last_changed_run_id = CASE WHEN sinks.receiver IS NOT excluded.receiver
		     OR sinks.preview IS NOT excluded.preview
		     OR sinks.hostname IS NOT excluded.hostname
		     THEN excluded.last_changed_run_id ELSE sinks.last_changed_run_id END`,
		row.BundleURL, row.Name, row.Receiver, row.Preview, row.Offset,
		row.Hostname, runID, runID)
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
	if row.Hostname == "" {
		row.Hostname = urlHost(row.URL)
	}
	_, err := d.db.ExecContext(ctx,
		`INSERT INTO cats (url, name, count, hostname, first_run_id, last_changed_run_id)
		 VALUES (?, ?, ?, ?, ?, ?)
		 ON CONFLICT (url, name) DO UPDATE SET
		   count = cats.count + excluded.count, hostname = excluded.hostname,
		   last_changed_run_id = CASE WHEN excluded.count <> 0 OR cats.hostname IS NOT excluded.hostname
		     THEN excluded.last_changed_run_id ELSE cats.last_changed_run_id END`,
		row.URL, row.Name, row.Count, row.Hostname, runID, runID)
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

func urlHost(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return strings.ToLower(parsed.Hostname())
}
