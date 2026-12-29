package store

import (
	"context"
	"database/sql"
	"strings"
	"time"
)

// sqlExecer is the shared ExecContext surface of *sql.DB and *sql.Tx so
// row upserts can run inside blob transactions.
type sqlExecer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

// UpsertPage writes one crawled page row. runID stamps provenance: the
// inserting run owns first_run_id; a re-crawl stamps last_changed_run_id
// only when the body hash or status actually changed.
func (d *DB) UpsertPage(ctx context.Context, page Page, runID int64) error {
	tx, err := d.db.BeginTx(ctx, nil)
	if err != nil {
		return wrap("begin page", err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO pages (hostname, url, status_code, title, content_type,
		                    tech, body_hash, missing_security_headers,
		                    cookie_issues, private_range, error, denial_shape, rendered, first_run_id)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT (url) DO UPDATE SET
		   hostname = excluded.hostname,
		   status_code = excluded.status_code,
		   title = excluded.title,
		   content_type = excluded.content_type,
		   tech = excluded.tech,
		   body_hash = excluded.body_hash,
		   missing_security_headers = excluded.missing_security_headers,
		   cookie_issues = excluded.cookie_issues,
		   private_range = excluded.private_range,
		   error = excluded.error,
		   denial_shape = excluded.denial_shape,
		   rendered = excluded.rendered,
		   last_changed_run_id = CASE WHEN pages.body_hash <> excluded.body_hash
		                              OR pages.status_code <> excluded.status_code
		                             THEN ? ELSE pages.last_changed_run_id END`,
		page.Hostname, page.URL, page.StatusCode, page.Title, page.ContentType,
		joinPack(page.Tech), page.BodyHash, joinPack(page.MissingSecurityHeaders),
		joinPack(page.CookieIssues), boolToInt(page.PrivateRange), page.Error,
		page.DenialShape, boolToInt(page.Rendered), runID, runID); err != nil {
		return wrap("upsert page", err)
	}
	for _, header := range page.Headers {
		if err := upsertPageHeader(ctx, tx, header, runID); err != nil {
			return err
		}
	}
	for _, cookie := range page.Cookies {
		if err := upsertPageCookie(ctx, tx, cookie, runID); err != nil {
			return err
		}
	}
	for _, param := range page.Params {
		if err := upsertParam(ctx, tx, param, runID); err != nil {
			return err
		}
	}
	for _, shape := range page.IDShapes {
		if err := upsertIDShape(ctx, tx, shape, runID); err != nil {
			return err
		}
	}
	// Custom fields land in their own table with provenance.
	for _, field := range page.CustomFields {
		name, value, found := strings.Cut(field, "=")
		if !found {
			continue
		}
		if err := upsertCustomField(ctx, tx, name, value, "page", page.URL, runID); err != nil {
			return err
		}
	}
	return wrap("commit page", tx.Commit())
}

// Page is one row of pages.
type Page struct {
	Hostname               string
	URL                    string
	StatusCode             int
	Title                  string
	ContentType            string
	Tech                   []string
	CustomFields           []string
	BodyHash               string
	MissingSecurityHeaders []string
	CookieIssues           []string
	PrivateRange           bool
	Error                  string
	NXDomain               bool
	RedirectTarget         string
	DenialShape            string
	Rendered               bool
	Headers                []PageHeader
	Cookies                []PageCookie
	Params                 []PageParam
	IDShapes               []PageIDShape
}

// ListPages returns page rows (query matches a hostname substring,
// per the view_target substring contract). The per-page header, cookie,
// param, and ID-shape evidence lives in its own tables read through
// the dedicated list functions; this reader never joins it, and the
// matching Page fields stay zero on these rows by design.
func (d *DB) ListPages(ctx context.Context, query string, limit int) ([]Page, error) {
	sqlQuery := `SELECT hostname, url, status_code, title, content_type, tech,
	                 body_hash, missing_security_headers, cookie_issues,
	                 private_range, error, denial_shape, rendered
	          FROM pages`
	args := []any{}
	if query != "" {
		sqlQuery += ` WHERE hostname LIKE ? ESCAPE '\'`
		args = append(args, "%"+escapeLike(query)+"%")
	}
	sqlQuery += ` ORDER BY url LIMIT ?`
	args = append(args, limit)

	rows, err := d.db.QueryContext(ctx, sqlQuery, args...)
	if err != nil {
		return nil, wrap("list pages", err)
	}
	defer rows.Close()

	var out []Page
	for rows.Next() {
		var row Page
		var tech, headers, cookies string
		var private, rendered int
		if err := rows.Scan(&row.Hostname, &row.URL, &row.StatusCode, &row.Title,
			&row.ContentType, &tech, &row.BodyHash, &headers, &cookies,
			&private, &row.Error, &row.DenialShape, &rendered); err != nil {
			return nil, wrap("scan page", err)
		}
		row.Tech = splitPack(tech)
		row.MissingSecurityHeaders = splitPack(headers)
		row.CookieIssues = splitPack(cookies)
		row.PrivateRange = private == 1
		row.Rendered = rendered == 1
		out = append(out, row)
	}
	return out, wrap("iterate pages", rows.Err())
}
func (d *DB) CountPages(ctx context.Context) (int, error) {
	var count int
	if err := d.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM pages`).Scan(&count); err != nil {
		return 0, wrap("count pages", err)
	}
	return count, nil
}

// UpsertDoc records one probed doc path outcome.
func (d *DB) UpsertDoc(ctx context.Context, hostname, url, docType string, statusCode int, runID int64) error {
	if hostname == "" {
		hostname = urlHost(url)
	}
	_, err := d.db.ExecContext(ctx,
		`INSERT INTO docs (hostname, url, doc_type, status_code, first_run_id, last_changed_run_id)
		 VALUES (?, ?, ?, ?, ?, ?)
		 ON CONFLICT (hostname, url) DO UPDATE SET
		   doc_type = excluded.doc_type, status_code = excluded.status_code,
		   last_changed_run_id = CASE WHEN docs.doc_type IS NOT excluded.doc_type
		     OR docs.status_code IS NOT excluded.status_code
		     THEN excluded.last_changed_run_id ELSE docs.last_changed_run_id END`,
		hostname, url, docType, statusCode, runID, runID)
	return wrap("upsert doc", err)
}

// ListDocs returns doc rows (query matches a hostname substring,
// per the view_target substring contract).
func (d *DB) ListDocs(ctx context.Context, query string, limit int) ([]Doc, error) {
	sqlQuery := `SELECT hostname, url, doc_type, status_code FROM docs`
	args := []any{}
	if query != "" {
		sqlQuery += ` WHERE hostname LIKE ? ESCAPE '\'`
		args = append(args, "%"+escapeLike(query)+"%")
	}
	sqlQuery += ` ORDER BY url LIMIT ?`
	args = append(args, limit)

	rows, err := d.db.QueryContext(ctx, sqlQuery, args...)
	if err != nil {
		return nil, wrap("list docs", err)
	}
	defer rows.Close()

	var out []Doc
	for rows.Next() {
		var row Doc
		if err := rows.Scan(&row.Hostname, &row.URL, &row.DocType, &row.StatusCode); err != nil {
			return nil, wrap("scan doc", err)
		}
		out = append(out, row)
	}
	return out, wrap("iterate docs", rows.Err())
}

// Doc is one row of docs.
type Doc struct {
	Hostname   string
	URL        string
	DocType    string
	StatusCode int
}

// upsertBundle writes one JS bundle row without touching blob
// accounting; the blob-aware path is StoreBundle. runID stamps
// provenance the same way UpsertPage does. Internal: kept unexported
// for callers that own their own blob bookkeeping.
func upsertBundle(ctx context.Context, exec sqlExecer, bundle Bundle, runID int64) error {
	_, err := exec.ExecContext(ctx,
		`INSERT INTO js_bundles (url, bundle_host, status_code, bundler, body_hash,
		                         blob_hash, size_bytes, error, first_run_id)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT (url) DO UPDATE SET
		   bundle_host = excluded.bundle_host,
		   status_code = excluded.status_code,
		   bundler = excluded.bundler,
		   body_hash = excluded.body_hash,
		   blob_hash = excluded.blob_hash,
		   size_bytes = excluded.size_bytes,
		   error = excluded.error,
		   last_changed_run_id = CASE WHEN js_bundles.body_hash <> excluded.body_hash
		                              OR js_bundles.status_code <> excluded.status_code
		                             THEN ? ELSE js_bundles.last_changed_run_id END`,
		bundle.URL, bundle.BundleHost, bundle.StatusCode, bundle.Bundler,
		bundle.BodyHash, bundle.BlobHash, bundle.SizeBytes, bundle.Error, runID, runID)
	return wrap("upsert bundle", err)
}

// Bundle is one row of js_bundles.
type Bundle struct {
	URL        string
	BundleHost string
	StatusCode int
	Bundler    string
	BodyHash   string
	BlobHash   string
	SizeBytes  int64
	Error      string
}

func (d *DB) ListBundles(ctx context.Context, bundleHost string, limit int) ([]Bundle, error) {
	query := `SELECT url, bundle_host, status_code, bundler, body_hash, blob_hash, size_bytes, error
	          FROM js_bundles`
	args := []any{}
	if bundleHost != "" {
		query += ` WHERE bundle_host = ?`
		args = append(args, bundleHost)
	}
	query += ` ORDER BY url LIMIT ?`
	args = append(args, limit)

	rows, err := d.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, wrap("list bundles", err)
	}
	defer rows.Close()

	var out []Bundle
	for rows.Next() {
		var row Bundle
		if err := rows.Scan(&row.URL, &row.BundleHost, &row.StatusCode,
			&row.Bundler, &row.BodyHash, &row.BlobHash, &row.SizeBytes, &row.Error); err != nil {
			return nil, wrap("scan bundle", err)
		}
		out = append(out, row)
	}
	return out, wrap("iterate bundles", rows.Err())
}

// UpsertEndpoint records one JS-mined endpoint with its in-scope flag.
// runID stamps first_run_id on the inserting run only.
func (d *DB) UpsertEndpoint(ctx context.Context, endpoint, bundleURL string,
	inScope bool, runID int64) error {
	host := urlHost(endpoint)
	if host == "" {
		host = urlHost(bundleURL)
	}
	_, err := d.db.ExecContext(ctx,
		`INSERT INTO js_endpoints (endpoint, bundle_url, hostname, in_scope, first_run_id, last_changed_run_id)
		 VALUES (?, ?, ?, ?, ?, ?)
		 ON CONFLICT (endpoint, bundle_url) DO UPDATE SET
		   hostname = excluded.hostname,
		   in_scope = excluded.in_scope,
		   last_changed_run_id = CASE WHEN js_endpoints.in_scope IS NOT excluded.in_scope
		     OR js_endpoints.hostname IS NOT excluded.hostname
		     THEN excluded.last_changed_run_id ELSE js_endpoints.last_changed_run_id END`,
		endpoint, bundleURL, host, boolToInt(inScope), runID, runID)
	return wrap("upsert endpoint", err)
}

// ListEndpoints returns endpoint rows (query matches a substring).
func (d *DB) ListEndpoints(ctx context.Context, query string, limit int) ([]Endpoint, error) {
	sqlQuery := `SELECT endpoint, bundle_url, in_scope FROM js_endpoints`
	args := []any{}
	if query != "" {
		sqlQuery += ` WHERE endpoint LIKE ? ESCAPE '\'`
		args = append(args, "%"+escapeLike(query)+"%")
	}
	sqlQuery += ` ORDER BY endpoint, bundle_url LIMIT ?`
	args = append(args, limit)

	rows, err := d.db.QueryContext(ctx, sqlQuery, args...)
	if err != nil {
		return nil, wrap("list endpoints", err)
	}
	defer rows.Close()

	var out []Endpoint
	for rows.Next() {
		var row Endpoint
		var inScope int
		if err := rows.Scan(&row.Endpoint, &row.BundleURL, &inScope); err != nil {
			return nil, wrap("scan endpoint", err)
		}
		row.InScope = inScope == 1
		out = append(out, row)
	}
	return out, wrap("iterate endpoints", rows.Err())
}

// Endpoint is one row of js_endpoints.
type Endpoint struct {
	Endpoint  string
	BundleURL string
	InScope   bool
}

// UpsertSecret records one truncated secret preview. runID stamps
// first_run_id on the inserting run only; a re-found secret updates
// confidence without moving its origin.
func (d *DB) UpsertSecret(ctx context.Context, label, preview, bundleURL,
	confidence string, runID int64) error {
	host := urlHost(bundleURL)
	_, err := d.db.ExecContext(ctx,
		`INSERT INTO js_secrets (label, preview, bundle_url, hostname, confidence, first_run_id, last_changed_run_id)
		 VALUES (?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT (label, preview, bundle_url) DO UPDATE SET
		   hostname = excluded.hostname,
		   confidence = excluded.confidence,
		   last_changed_run_id = CASE WHEN js_secrets.confidence IS NOT excluded.confidence
		     OR js_secrets.hostname IS NOT excluded.hostname
		     THEN excluded.last_changed_run_id ELSE js_secrets.last_changed_run_id END`,
		label, preview, bundleURL, host, confidence, runID, runID)
	return wrap("upsert secret", err)
}

// ListSecrets returns secret rows.
func (d *DB) ListSecrets(ctx context.Context, limit int) ([]Secret, error) {
	rows, err := d.db.QueryContext(ctx,
		`SELECT label, preview, bundle_url, confidence FROM js_secrets
		 ORDER BY label, preview, bundle_url LIMIT ?`, limit)
	if err != nil {
		return nil, wrap("list secrets", err)
	}
	defer rows.Close()

	var out []Secret
	for rows.Next() {
		var row Secret
		if err := rows.Scan(&row.Label, &row.Preview, &row.BundleURL, &row.Confidence); err != nil {
			return nil, wrap("scan secret", err)
		}
		out = append(out, row)
	}
	return out, wrap("iterate secrets", rows.Err())
}

// Secret is one row of js_secrets.
type Secret struct {
	Label      string
	Preview    string
	BundleURL  string
	Confidence string
}

// upsertSourceMap records one source map row without touching blob
// accounting; the blob-aware path is StoreSourceMap.
func upsertSourceMap(ctx context.Context, exec sqlExecer, sourceMap SourceMap, runID int64) error {
	host := urlHost(sourceMap.BundleURL)
	_, err := exec.ExecContext(ctx,
		`INSERT INTO js_source_maps (bundle_url, hostname, map_url, status_code, source_count,
		                              secret_labels, blob_hash, size_bytes, error,
		                              first_run_id, last_changed_run_id)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT (bundle_url) DO UPDATE SET
		   hostname = excluded.hostname,
		   map_url = excluded.map_url,
		   status_code = excluded.status_code,
		   source_count = excluded.source_count,
		   secret_labels = excluded.secret_labels,
		   blob_hash = CASE WHEN excluded.error <> '' AND excluded.blob_hash = ''
		       THEN js_source_maps.blob_hash ELSE excluded.blob_hash END,
		   size_bytes = CASE WHEN excluded.error <> '' AND excluded.blob_hash = ''
		       THEN js_source_maps.size_bytes ELSE excluded.size_bytes END,
		   error = excluded.error,
		   last_changed_run_id = CASE WHEN js_source_maps.map_url IS NOT excluded.map_url
		     OR js_source_maps.status_code IS NOT excluded.status_code
		     OR js_source_maps.source_count IS NOT excluded.source_count
		     OR js_source_maps.secret_labels IS NOT excluded.secret_labels
		     OR ((excluded.error = '' OR excluded.blob_hash <> '')
		         AND js_source_maps.blob_hash IS NOT excluded.blob_hash)
		     OR js_source_maps.error IS NOT excluded.error
		     THEN excluded.last_changed_run_id ELSE js_source_maps.last_changed_run_id END`,
		sourceMap.BundleURL, host, sourceMap.MapURL, sourceMap.StatusCode,
		sourceMap.SourceCount, joinPack(sourceMap.SecretLabels),
		sourceMap.BlobHash, sourceMap.SizeBytes, sourceMap.Error, runID, runID)
	return wrap("upsert source map", err)
}

// SourceMap is one row of js_source_maps.
type SourceMap struct {
	BundleURL    string
	MapURL       string
	StatusCode   int
	SourceCount  int
	SecretLabels []string
	BlobHash     string
	SizeBytes    int64
	Error        string
}

// ListSourceMaps returns source map rows.
func (d *DB) ListSourceMaps(ctx context.Context, limit int) ([]SourceMap, error) {
	rows, err := d.db.QueryContext(ctx,
		`SELECT bundle_url, map_url, status_code, source_count, secret_labels,
		        blob_hash, size_bytes, error
		 FROM js_source_maps ORDER BY bundle_url LIMIT ?`, limit)
	if err != nil {
		return nil, wrap("list source maps", err)
	}
	defer rows.Close()

	var out []SourceMap
	for rows.Next() {
		var row SourceMap
		var labels string
		if err := rows.Scan(&row.BundleURL, &row.MapURL, &row.StatusCode,
			&row.SourceCount, &labels, &row.BlobHash, &row.SizeBytes, &row.Error); err != nil {
			return nil, wrap("scan source map", err)
		}
		row.SecretLabels = splitPack(labels)
		out = append(out, row)
	}
	return out, wrap("iterate source maps", rows.Err())
}

// UpsertRoute records one framework route.
func (d *DB) UpsertRoute(ctx context.Context, route, params, bundleURL, framework string, runID int64) error {
	host := urlHost(bundleURL)
	_, err := d.db.ExecContext(ctx,
		`INSERT INTO routes (route, params, bundle_url, hostname, framework, first_run_id, last_changed_run_id)
		 VALUES (?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT (route, bundle_url) DO UPDATE SET
		   params = excluded.params, hostname = excluded.hostname, framework = excluded.framework,
		   last_changed_run_id = CASE WHEN routes.params IS NOT excluded.params
		     OR routes.framework IS NOT excluded.framework
		     OR routes.hostname IS NOT excluded.hostname
		     THEN excluded.last_changed_run_id ELSE routes.last_changed_run_id END`,
		route, params, bundleURL, host, framework, runID, runID)
	return wrap("upsert route", err)
}

// ListRoutes returns route rows.
func (d *DB) ListRoutes(ctx context.Context, limit int) ([]Route, error) {
	rows, err := d.db.QueryContext(ctx,
		`SELECT route, params, bundle_url, framework FROM routes
		 ORDER BY route, bundle_url LIMIT ?`, limit)
	if err != nil {
		return nil, wrap("list routes", err)
	}
	defer rows.Close()

	var out []Route
	for rows.Next() {
		var row Route
		if err := rows.Scan(&row.Route, &row.Params, &row.BundleURL, &row.Framework); err != nil {
			return nil, wrap("scan route", err)
		}
		out = append(out, row)
	}
	return out, wrap("iterate routes", rows.Err())
}

// Route is one row of routes.
type Route struct {
	Route     string
	Params    string
	BundleURL string
	Framework string
}

// UpsertBundleDep records one dependency extracted from a bundle.
func (d *DB) UpsertBundleDep(
	ctx context.Context, pkg, pinnedVersion, bundleURL, hostname, provenance string, runID int64,
) error {
	if hostname == "" {
		hostname = urlHost(bundleURL)
	}
	_, err := d.db.ExecContext(ctx,
		`INSERT INTO bundle_deps (package, pinned_version, bundle_url, hostname, provenance,
		   first_run_id, last_changed_run_id)
		 VALUES (?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT (package, bundle_url) DO UPDATE SET
		   pinned_version = excluded.pinned_version,
		   hostname = excluded.hostname,
		   provenance = excluded.provenance,
		   last_changed_run_id = CASE WHEN bundle_deps.pinned_version IS NOT excluded.pinned_version
		     OR bundle_deps.hostname IS NOT excluded.hostname
		     OR bundle_deps.provenance IS NOT excluded.provenance
		     THEN excluded.last_changed_run_id ELSE bundle_deps.last_changed_run_id END`,
		pkg, pinnedVersion, bundleURL, hostname, provenance, runID, runID)
	return wrap("upsert bundle dep", err)
}

// ListBundleDeps returns dependency rows.
func (d *DB) ListBundleDeps(ctx context.Context, limit int) ([]BundleDep, error) {
	rows, err := d.db.QueryContext(ctx,
		`SELECT package, pinned_version, bundle_url, hostname, provenance
		 FROM bundle_deps ORDER BY package, bundle_url LIMIT ?`, limit)
	if err != nil {
		return nil, wrap("list bundle deps", err)
	}
	defer rows.Close()

	var out []BundleDep
	for rows.Next() {
		var row BundleDep
		if err := rows.Scan(&row.Package, &row.PinnedVersion, &row.BundleURL,
			&row.Hostname, &row.Provenance); err != nil {
			return nil, wrap("scan bundle dep", err)
		}
		out = append(out, row)
	}
	return out, wrap("iterate bundle deps", rows.Err())
}

// BundleDep is one row of bundle_deps.
type BundleDep struct {
	Package       string
	PinnedVersion string
	BundleURL     string
	Hostname      string
	Provenance    string
}

// UpsertForm records one form.
func (d *DB) UpsertForm(
	ctx context.Context, pageURL, action, method, enctype string, fields []string, runID int64,
) error {
	host := urlHost(pageURL)
	_, err := d.db.ExecContext(ctx,
		`INSERT INTO forms (page_url, hostname, action, method, enctype, fields, first_run_id, last_changed_run_id)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT (page_url, action, method) DO UPDATE SET
		   hostname = excluded.hostname, enctype = excluded.enctype, fields = excluded.fields,
		   last_changed_run_id = CASE WHEN forms.enctype IS NOT excluded.enctype
		     OR forms.fields IS NOT excluded.fields
		     OR forms.hostname IS NOT excluded.hostname
		     THEN excluded.last_changed_run_id ELSE forms.last_changed_run_id END`,
		pageURL, host, action, method, enctype, joinPack(fields), runID, runID)
	return wrap("upsert form", err)
}

// ListForms returns form rows (query matches a page_url substring,
// per the view_target substring contract).
func (d *DB) ListForms(ctx context.Context, query string, limit int) ([]Form, error) {
	sqlQuery := `SELECT page_url, action, method, enctype, fields FROM forms`
	args := []any{}
	if query != "" {
		sqlQuery += ` WHERE page_url LIKE ? ESCAPE '\'`
		args = append(args, "%"+escapeLike(query)+"%")
	}
	sqlQuery += ` ORDER BY page_url, action LIMIT ?`
	args = append(args, limit)

	rows, err := d.db.QueryContext(ctx, sqlQuery, args...)
	if err != nil {
		return nil, wrap("list forms", err)
	}
	defer rows.Close()

	var out []Form
	for rows.Next() {
		var row Form
		var fields string
		if err := rows.Scan(&row.PageURL, &row.Action, &row.Method,
			&row.Enctype, &fields); err != nil {
			return nil, wrap("scan form", err)
		}
		row.Fields = splitPack(fields)
		out = append(out, row)
	}
	return out, wrap("iterate forms", rows.Err())
}

// Form is one row of forms.
type Form struct {
	PageURL string
	Action  string
	Method  string
	Enctype string
	Fields  []string
}

// UpsertCustomField records one extracted custom field value.
func (d *DB) UpsertCustomField(ctx context.Context, name, value, part, sourceURL string, runID int64) error {
	return upsertCustomField(ctx, d.db, name, value, part, sourceURL, runID)
}

func upsertCustomField(
	ctx context.Context, exec sqlExecer, name, value, part, sourceURL string, runID int64,
) error {
	host := urlHost(sourceURL)
	_, err := exec.ExecContext(ctx,
		`INSERT INTO custom_fields (name, value, hostname, part, source_url, first_run_id, last_changed_run_id)
		 VALUES (?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT (name, value, source_url) DO UPDATE SET
		   hostname = excluded.hostname, part = excluded.part,
		   last_changed_run_id = CASE WHEN custom_fields.part IS NOT excluded.part
		     OR custom_fields.hostname IS NOT excluded.hostname
		     THEN excluded.last_changed_run_id ELSE custom_fields.last_changed_run_id END`,
		name, value, host, part, sourceURL, runID, runID)
	return wrap("upsert custom field", err)
}

// ListCustomFields returns custom field rows.
func (d *DB) ListCustomFields(ctx context.Context, limit int) ([]CustomField, error) {
	rows, err := d.db.QueryContext(ctx,
		`SELECT name, value, part, source_url FROM custom_fields
		 ORDER BY name, value LIMIT ?`, limit)
	if err != nil {
		return nil, wrap("list custom fields", err)
	}
	defer rows.Close()

	var out []CustomField
	for rows.Next() {
		var row CustomField
		if err := rows.Scan(&row.Name, &row.Value, &row.Part, &row.SourceURL); err != nil {
			return nil, wrap("scan custom field", err)
		}
		out = append(out, row)
	}
	return out, wrap("iterate custom fields", rows.Err())
}

// CustomField is one row of custom_fields.
type CustomField struct {
	Name      string
	Value     string
	Part      string
	SourceURL string
}

// UpsertTechVersion records one decomposed product/version pair.
// Repeated evidence for the same key is a no-op, so the table stays
// bounded on hosts that serve the same page many times.
func (d *DB) UpsertTechVersion(ctx context.Context, record TechVersion, runID int64) error {
	host := urlHost(record.SourceURL)
	_, err := d.db.ExecContext(ctx,
		`INSERT INTO tech_versions (product, version, source, source_url, hostname, first_run_id, last_changed_run_id)
		 VALUES (?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT (product, version, source, source_url) DO UPDATE SET
		   hostname = excluded.hostname,
		   last_changed_run_id = CASE WHEN tech_versions.hostname IS NOT excluded.hostname
		     THEN excluded.last_changed_run_id ELSE tech_versions.last_changed_run_id END`,
		record.Product, record.Version, record.Source, record.SourceURL, host, runID, runID)
	return wrap("upsert tech version", err)
}

// ListTechVersions returns tech_versions rows (query matches a
// product substring, per the view_target substring contract).
func (d *DB) ListTechVersions(ctx context.Context, query string, limit int) ([]TechVersion, error) {
	sqlQuery := `SELECT product, version, source, source_url FROM tech_versions`
	args := []any{}
	if query != "" {
		sqlQuery += ` WHERE product LIKE ? ESCAPE '\'`
		args = append(args, "%"+escapeLike(query)+"%")
	}
	sqlQuery += ` ORDER BY product, version, source, source_url LIMIT ?`
	args = append(args, limit)

	rows, err := d.db.QueryContext(ctx, sqlQuery, args...)
	if err != nil {
		return nil, wrap("list tech versions", err)
	}
	defer rows.Close()

	var out []TechVersion
	for rows.Next() {
		var row TechVersion
		if err := rows.Scan(&row.Product, &row.Version, &row.Source, &row.SourceURL); err != nil {
			return nil, wrap("scan tech version", err)
		}
		out = append(out, row)
	}
	return out, wrap("iterate tech versions", rows.Err())
}

// TechVersion is one row of tech_versions.
type TechVersion struct {
	Product   string
	Version   string
	Source    string
	SourceURL string
}

// UpsertPulseResult records one pulse classification. Run provenance
// follows the discovery-table pattern: checked_run_id carries the
// latest run that classified the URL, first_checked_run_id survives
// from the inserting run, and previous_classification keeps the
// pre-overwrite value so the delta reader can report a change without
// query gymnastics over history.
func (d *DB) UpsertPulseResult(
	ctx context.Context, result PulseResult, checkedAt time.Time, runID int64,
) error {
	host := urlHost(result.URL)
	_, err := d.db.ExecContext(ctx,
		`INSERT INTO pulse_results (url, hostname, classification, status_code, title,
		                            final_url, checked_at, checked_run_id,
		                            first_checked_run_id, previous_classification, denial_shape)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, '', ?)
		 ON CONFLICT (url) DO UPDATE SET
		   hostname = excluded.hostname,
		   classification = excluded.classification,
		   status_code = excluded.status_code,
		   title = excluded.title,
		   final_url = excluded.final_url,
		   checked_at = excluded.checked_at,
		   checked_run_id = excluded.checked_run_id,
		   denial_shape = excluded.denial_shape,
		   previous_classification = pulse_results.classification`,
		result.URL, host, result.Classification, result.StatusCode, result.Title,
		result.FinalURL, checkedAt.UTC().Format(time.RFC3339), runID, runID,
		result.DenialShape)
	return wrap("upsert pulse result", err)
}

// PulseResult is one row of pulse_results.
type PulseResult struct {
	URL            string
	Classification string
	StatusCode     int
	Title          string
	FinalURL       string
	DenialShape    string
}

// HostPageErrorState reports a crawl host's page-error shape: how many
// page rows the host carries and how many of those carry a non-empty
// error. The caller treats errored == total > 0 as "the crawl recorded
// nothing but failures" - the resurrection-pulse evidence - and
// total == 0 as "no page data at all" (crawl returned before writing).
func (d *DB) HostPageErrorState(ctx context.Context, host string) (errored int, total int, err error) {
	row := d.db.QueryRowContext(ctx,
		`SELECT COUNT(*),
		        COALESCE(SUM(CASE WHEN error <> '' THEN 1 ELSE 0 END), 0)
		 FROM pages WHERE hostname = ?`, host)
	if err = row.Scan(&total, &errored); err != nil {
		return 0, 0, wrap("page error state", err)
	}
	return errored, total, nil
}

// ListPulseResults returns pulse rows (query matches a URL substring,
// per the view_target substring contract).
func (d *DB) ListPulseResults(ctx context.Context, query string, limit int) ([]PulseResult, error) {
	sqlQuery := `SELECT url, classification, status_code, title, final_url, denial_shape
	          FROM pulse_results`
	args := []any{}
	if query != "" {
		sqlQuery += ` WHERE url LIKE ? ESCAPE '\'`
		args = append(args, "%"+escapeLike(query)+"%")
	}
	sqlQuery += ` ORDER BY url LIMIT ?`
	args = append(args, limit)

	rows, err := d.db.QueryContext(ctx, sqlQuery, args...)
	if err != nil {
		return nil, wrap("list pulse results", err)
	}
	defer rows.Close()

	var out []PulseResult
	for rows.Next() {
		var row PulseResult
		if err := rows.Scan(&row.URL, &row.Classification, &row.StatusCode,
			&row.Title, &row.FinalURL, &row.DenialShape); err != nil {
			return nil, wrap("scan pulse result", err)
		}
		out = append(out, row)
	}
	return out, wrap("iterate pulse results", rows.Err())
}

func boolToInt(value bool) int {
	if value {
		return 1
	}
	return 0
}
