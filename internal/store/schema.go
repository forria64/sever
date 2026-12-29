package store

import (
	"context"
	"database/sql"
	"fmt"
	"strings"

	"github.com/forria64/sever/internal/scope"
)

// schemaVersion is the current store schema version.
const schemaVersion = 8

const schemaSQL = `
CREATE TABLE IF NOT EXISTS schema_version (
	version INTEGER PRIMARY KEY CHECK (version > 0)
);

CREATE TABLE IF NOT EXISTS runs (
	run_id      INTEGER PRIMARY KEY AUTOINCREMENT,
	started_at  TEXT NOT NULL,
	finished_at TEXT,
	state       TEXT NOT NULL,
	stage       TEXT NOT NULL,
	done        INTEGER NOT NULL DEFAULT 0,
	total       INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS subdomains (
	hostname    TEXT PRIMARY KEY,
	sources     TEXT NOT NULL,
	ips         TEXT NOT NULL DEFAULT '',
	gate_class  TEXT NOT NULL DEFAULT '',
	gate_signal TEXT NOT NULL DEFAULT '',
	resolution  TEXT NOT NULL DEFAULT '',
	first_seen  TEXT NOT NULL,
	first_run_id INTEGER NOT NULL DEFAULT 0,
	live_run_id  INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS urls (
	url                 TEXT PRIMARY KEY,
	hostname            TEXT NOT NULL DEFAULT '',
	sources             TEXT NOT NULL,
	first_run_id        INTEGER NOT NULL DEFAULT 0,
	last_changed_run_id INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS dns (
	owner               TEXT NOT NULL,
	rtype               TEXT NOT NULL,
	value               TEXT NOT NULL,
	ttl                 INTEGER NOT NULL DEFAULT 0,
	first_run_id        INTEGER NOT NULL DEFAULT 0,
	last_changed_run_id INTEGER NOT NULL DEFAULT 0,
	PRIMARY KEY (owner, rtype, value)
);

CREATE TABLE IF NOT EXISTS ip_records (
	ip                  TEXT PRIMARY KEY,
	ptr                 TEXT NOT NULL DEFAULT '',
	asn                 INTEGER NOT NULL DEFAULT 0,
	asn_name            TEXT NOT NULL DEFAULT '',
	prefix              TEXT NOT NULL DEFAULT '',
	country             TEXT NOT NULL DEFAULT '',
	proxied             INTEGER NOT NULL DEFAULT 0,
	asn_prefixes        TEXT NOT NULL DEFAULT '',
	reverse_sweep_names TEXT NOT NULL DEFAULT '',
	queries_spent       INTEGER NOT NULL DEFAULT 0,
	internetdb_ports    TEXT NOT NULL DEFAULT '',
	internetdb_cpes     TEXT NOT NULL DEFAULT '',
	internetdb_tags    TEXT NOT NULL DEFAULT '',
	hosting             TEXT NOT NULL DEFAULT '',
	first_run_id       INTEGER NOT NULL DEFAULT 0,
	last_changed_run_id INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS pages (
	hostname                 TEXT NOT NULL,
	url                      TEXT PRIMARY KEY,
	status_code              INTEGER NOT NULL DEFAULT 0,
	title                    TEXT NOT NULL DEFAULT '',
	content_type             TEXT NOT NULL DEFAULT '',
	tech                     TEXT NOT NULL DEFAULT '',
	body_hash                TEXT NOT NULL DEFAULT '',
	missing_security_headers TEXT NOT NULL DEFAULT '',
	cookie_issues            TEXT NOT NULL DEFAULT '',
	private_range            INTEGER NOT NULL DEFAULT 0,
	error                    TEXT NOT NULL DEFAULT '',
	denial_shape             TEXT NOT NULL DEFAULT '',
	rendered                 INTEGER NOT NULL DEFAULT 0,
	first_run_id             INTEGER NOT NULL DEFAULT 0,
	last_changed_run_id      INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_pages_hostname ON pages (hostname);

CREATE TABLE IF NOT EXISTS docs (
	hostname            TEXT NOT NULL,
	url                 TEXT NOT NULL,
	doc_type            TEXT NOT NULL,
	status_code         INTEGER NOT NULL DEFAULT 0,
	first_run_id        INTEGER NOT NULL DEFAULT 0,
	last_changed_run_id INTEGER NOT NULL DEFAULT 0,
	PRIMARY KEY (hostname, url)
);

	CREATE TABLE IF NOT EXISTS js_bundles (
	url                TEXT PRIMARY KEY,
	bundle_host        TEXT NOT NULL,
	status_code        INTEGER NOT NULL DEFAULT 0,
	bundler            TEXT NOT NULL DEFAULT '',
	body_hash          TEXT NOT NULL DEFAULT '',
	blob_hash          TEXT NOT NULL DEFAULT '',
	size_bytes         INTEGER NOT NULL DEFAULT 0,
	error              TEXT NOT NULL DEFAULT '',
	first_run_id       INTEGER NOT NULL DEFAULT 0,
	last_changed_run_id INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS js_endpoints (
endpoint            TEXT NOT NULL,
bundle_url          TEXT NOT NULL,
hostname            TEXT NOT NULL DEFAULT '',
in_scope            INTEGER NOT NULL DEFAULT 0,
first_run_id        INTEGER NOT NULL DEFAULT 0,
last_changed_run_id INTEGER NOT NULL DEFAULT 0,
PRIMARY KEY (endpoint, bundle_url)
);

CREATE TABLE IF NOT EXISTS js_secrets (
label               TEXT NOT NULL,
preview             TEXT NOT NULL,
bundle_url          TEXT NOT NULL,
hostname            TEXT NOT NULL DEFAULT '',
confidence          TEXT NOT NULL DEFAULT '',
first_run_id        INTEGER NOT NULL DEFAULT 0,
last_changed_run_id INTEGER NOT NULL DEFAULT 0,
PRIMARY KEY (label, preview, bundle_url)
);

CREATE TABLE IF NOT EXISTS js_source_maps (
bundle_url          TEXT PRIMARY KEY,
hostname            TEXT NOT NULL DEFAULT '',
map_url             TEXT NOT NULL DEFAULT '',
status_code         INTEGER NOT NULL DEFAULT 0,
source_count        INTEGER NOT NULL DEFAULT 0,
secret_labels       TEXT NOT NULL DEFAULT '',
blob_hash           TEXT NOT NULL DEFAULT '',
size_bytes          INTEGER NOT NULL DEFAULT 0,
error               TEXT NOT NULL DEFAULT '',
first_run_id        INTEGER NOT NULL DEFAULT 0,
last_changed_run_id INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS routes (
	route               TEXT NOT NULL,
	params              TEXT NOT NULL DEFAULT '',
	bundle_url          TEXT NOT NULL,
	hostname            TEXT NOT NULL DEFAULT '',
	framework           TEXT NOT NULL DEFAULT '',
	first_run_id        INTEGER NOT NULL DEFAULT 0,
	last_changed_run_id INTEGER NOT NULL DEFAULT 0,
	PRIMARY KEY (route, bundle_url)
);

CREATE TABLE IF NOT EXISTS bundle_deps (
	package             TEXT NOT NULL,
	pinned_version      TEXT NOT NULL DEFAULT '',
	bundle_url          TEXT NOT NULL,
	hostname            TEXT NOT NULL DEFAULT '',
	provenance          TEXT NOT NULL DEFAULT '',
	first_run_id        INTEGER NOT NULL DEFAULT 0,
	last_changed_run_id INTEGER NOT NULL DEFAULT 0,
	PRIMARY KEY (package, bundle_url)
);

CREATE TABLE IF NOT EXISTS forms (
	page_url            TEXT NOT NULL,
	hostname            TEXT NOT NULL DEFAULT '',
	action              TEXT NOT NULL DEFAULT '',
	method              TEXT NOT NULL DEFAULT '',
	enctype             TEXT NOT NULL DEFAULT '',
	fields              TEXT NOT NULL DEFAULT '',
	first_run_id        INTEGER NOT NULL DEFAULT 0,
	last_changed_run_id INTEGER NOT NULL DEFAULT 0,
	PRIMARY KEY (page_url, action, method)
);

CREATE TABLE IF NOT EXISTS custom_fields (
	name                TEXT NOT NULL,
	value               TEXT NOT NULL,
	hostname            TEXT NOT NULL DEFAULT '',
	part                TEXT NOT NULL DEFAULT '',
	source_url          TEXT NOT NULL,
	first_run_id        INTEGER NOT NULL DEFAULT 0,
	last_changed_run_id INTEGER NOT NULL DEFAULT 0,
	PRIMARY KEY (name, value, source_url)
);

CREATE TABLE IF NOT EXISTS tech_versions (
	product             TEXT NOT NULL,
	version             TEXT NOT NULL,
	source              TEXT NOT NULL,
	source_url          TEXT NOT NULL DEFAULT '',
	hostname            TEXT NOT NULL DEFAULT '',
	first_run_id        INTEGER NOT NULL DEFAULT 0,
	last_changed_run_id INTEGER NOT NULL DEFAULT 0,
	PRIMARY KEY (product, version, source, source_url)
);

CREATE TABLE IF NOT EXISTS pulse_results (
	url                     TEXT PRIMARY KEY,
	hostname                TEXT NOT NULL DEFAULT '',
	classification          TEXT NOT NULL,
	status_code             INTEGER NOT NULL DEFAULT 0,
	title                   TEXT NOT NULL DEFAULT '',
	final_url               TEXT NOT NULL DEFAULT '',
	checked_at              TEXT NOT NULL,
	checked_run_id          INTEGER NOT NULL DEFAULT 0,
	first_checked_run_id    INTEGER NOT NULL DEFAULT 0,
	previous_classification TEXT NOT NULL DEFAULT '',
	denial_shape            TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS takeover (
	hostname            TEXT PRIMARY KEY,
	cname_target        TEXT NOT NULL DEFAULT '',
	service             TEXT NOT NULL DEFAULT '',
	viability           TEXT NOT NULL DEFAULT '',
	confirmed           INTEGER NOT NULL DEFAULT 0,
	evidence            TEXT NOT NULL DEFAULT '',
	first_run_id        INTEGER NOT NULL DEFAULT 0,
	last_changed_run_id INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS ports (
	ip                  TEXT NOT NULL,
	port                INTEGER NOT NULL,
	proto               TEXT NOT NULL,
	state               TEXT NOT NULL,
	service             TEXT NOT NULL DEFAULT '',
	product             TEXT NOT NULL DEFAULT '',
	version             TEXT NOT NULL DEFAULT '',
	hostnames           TEXT NOT NULL DEFAULT '',
	first_run_id        INTEGER NOT NULL DEFAULT 0,
	last_changed_run_id INTEGER NOT NULL DEFAULT 0,
	PRIMARY KEY (ip, port, proto)
);

CREATE TABLE IF NOT EXISTS mail (
	finding_id   INTEGER PRIMARY KEY AUTOINCREMENT,
	severity     TEXT NOT NULL,
	detail       TEXT NOT NULL,
	protocol     TEXT NOT NULL,
	first_run_id INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS mail_records (
	protocol     TEXT NOT NULL,
	detail_key   TEXT NOT NULL,
	detail_value TEXT NOT NULL,
	first_run_id INTEGER NOT NULL DEFAULT 0,
	PRIMARY KEY (protocol, detail_key, detail_value)
);

CREATE TABLE IF NOT EXISTS scope (
	entry       TEXT PRIMARY KEY,
	kind        TEXT NOT NULL,
	mode        TEXT NOT NULL DEFAULT 'include',
	set_run_id  INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS researcher_headers (
	name       TEXT NOT NULL COLLATE NOCASE PRIMARY KEY,
	value      TEXT NOT NULL,
	set_run_id INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS cves (
	cve_id              TEXT NOT NULL,
	sources             TEXT NOT NULL,
	published           TEXT NOT NULL DEFAULT '',
	cvss                REAL NOT NULL DEFAULT 0,
	kev                 INTEGER NOT NULL DEFAULT 0,
	epss                REAL NOT NULL DEFAULT 0,
	npms_score          REAL NOT NULL DEFAULT 0,
	description         TEXT NOT NULL DEFAULT '',
	matched_packages    TEXT NOT NULL DEFAULT '',
	first_run_id        INTEGER NOT NULL DEFAULT 0,
	last_changed_run_id INTEGER NOT NULL DEFAULT 0,
	PRIMARY KEY (cve_id)
);

CREATE TABLE IF NOT EXISTS cve_memo (
	product    TEXT NOT NULL,
	query_key  TEXT NOT NULL,
	result_json TEXT NOT NULL,
	fetched_at TEXT NOT NULL,
	PRIMARY KEY (product, query_key)
);

CREATE TABLE IF NOT EXISTS log_events (
	event_id INTEGER PRIMARY KEY AUTOINCREMENT,
	run_id   INTEGER NOT NULL,
	ts       TEXT NOT NULL,
	host     TEXT NOT NULL DEFAULT '',
	event    TEXT NOT NULL,
	detail   TEXT NOT NULL DEFAULT '',
	source   TEXT NOT NULL DEFAULT 'server',
	phase    TEXT NOT NULL DEFAULT '',
	scope    TEXT NOT NULL DEFAULT '',
	refs     TEXT NOT NULL DEFAULT '[]'
);
CREATE INDEX IF NOT EXISTS idx_log_events_run ON log_events (run_id, ts);

CREATE TABLE IF NOT EXISTS source_health (
	run_id   INTEGER NOT NULL,
	kind     TEXT NOT NULL,
	source   TEXT NOT NULL,
	reported INTEGER NOT NULL DEFAULT 0,
	status   TEXT NOT NULL,
	error    TEXT NOT NULL DEFAULT '',
	PRIMARY KEY (run_id, kind, source)
);

CREATE TABLE IF NOT EXISTS catch_all (
	run_id          INTEGER NOT NULL,
	zone            TEXT NOT NULL,
	has_baseline    INTEGER NOT NULL DEFAULT 0,
	baseline_status INTEGER NOT NULL DEFAULT 0,
	baseline_length INTEGER NOT NULL DEFAULT 0,
	baseline_words  INTEGER NOT NULL DEFAULT 0,
	baseline_lines  INTEGER NOT NULL DEFAULT 0,
	baseline_norm   INTEGER NOT NULL DEFAULT 0,
	probes_total    INTEGER NOT NULL DEFAULT 0,
	probes_wall     INTEGER NOT NULL DEFAULT 0,
	probes_matched  INTEGER NOT NULL DEFAULT 0,
	matched_hosts   INTEGER NOT NULL DEFAULT 0,
	representative  TEXT NOT NULL DEFAULT '',
	PRIMARY KEY (run_id, zone)
);

CREATE TABLE IF NOT EXISTS crawl_health (
	run_id           INTEGER NOT NULL,
	ip               TEXT NOT NULL,
	previous_outcome TEXT NOT NULL DEFAULT '',
	hosts_total      INTEGER NOT NULL DEFAULT 0,
	hosts_failed     INTEGER NOT NULL DEFAULT 0,
	hosts_recovered  INTEGER NOT NULL DEFAULT 0,
	fetch_timeouts   INTEGER NOT NULL DEFAULT 0,
	park_events      INTEGER NOT NULL DEFAULT 0,
	cooldown_retries INTEGER NOT NULL DEFAULT 0,
	outcome          TEXT NOT NULL DEFAULT '',
	PRIMARY KEY (run_id, ip)
);

CREATE TABLE IF NOT EXISTS specs (
	hostname            TEXT NOT NULL,
	url                 TEXT NOT NULL,
	kind                TEXT NOT NULL,
	format              TEXT NOT NULL DEFAULT '',
	spec_version        TEXT NOT NULL DEFAULT '',
	api_version         TEXT NOT NULL DEFAULT '',
	status_code         INTEGER NOT NULL DEFAULT 0,
	title               TEXT NOT NULL DEFAULT '',
	route_count         INTEGER NOT NULL DEFAULT 0,
	server_count        INTEGER NOT NULL DEFAULT 0,
	first_run_id        INTEGER NOT NULL DEFAULT 0,
	last_changed_run_id INTEGER NOT NULL DEFAULT 0,
	PRIMARY KEY (url)
);

CREATE TABLE IF NOT EXISTS spec_routes (
	spec_url            TEXT NOT NULL,
	hostname            TEXT NOT NULL DEFAULT '',
	route               TEXT NOT NULL,
	method              TEXT NOT NULL,
	params              TEXT NOT NULL DEFAULT '',
	auth                TEXT NOT NULL DEFAULT '',
	first_run_id        INTEGER NOT NULL DEFAULT 0,
	last_changed_run_id INTEGER NOT NULL DEFAULT 0,
	PRIMARY KEY (spec_url, route, method)
);

CREATE TABLE IF NOT EXISTS params (
	name         TEXT NOT NULL,
	location     TEXT NOT NULL,
	hostname     TEXT NOT NULL DEFAULT '',
	source_url   TEXT NOT NULL,
	first_run_id INTEGER NOT NULL DEFAULT 0,
	last_changed_run_id INTEGER NOT NULL DEFAULT 0,
	PRIMARY KEY (name, location, source_url)
);

CREATE TABLE IF NOT EXISTS id_shapes (
	shape        TEXT NOT NULL,
	prefix       TEXT NOT NULL DEFAULT '',
	hostname     TEXT NOT NULL DEFAULT '',
	source_url   TEXT NOT NULL,
	first_run_id INTEGER NOT NULL DEFAULT 0,
	last_changed_run_id INTEGER NOT NULL DEFAULT 0,
	PRIMARY KEY (shape, prefix, source_url)
);

CREATE TABLE IF NOT EXISTS host_tags (
	hostname     TEXT NOT NULL,
	tag          TEXT NOT NULL,
	source       TEXT NOT NULL,
	first_run_id INTEGER NOT NULL DEFAULT 0,
	last_changed_run_id INTEGER NOT NULL DEFAULT 0,
	PRIMARY KEY (hostname, tag, source)
);

CREATE TABLE IF NOT EXISTS page_headers (
	url                 TEXT NOT NULL,
	hostname            TEXT NOT NULL DEFAULT '',
	name                TEXT NOT NULL,
	value               TEXT NOT NULL DEFAULT '',
	first_run_id        INTEGER NOT NULL DEFAULT 0,
	last_changed_run_id INTEGER NOT NULL DEFAULT 0,
	PRIMARY KEY (url, name)
);

CREATE TABLE IF NOT EXISTS page_cookies (
	url                 TEXT NOT NULL,
	hostname            TEXT NOT NULL DEFAULT '',
	name                TEXT NOT NULL,
	http_only           INTEGER NOT NULL DEFAULT 0,
	secure              INTEGER NOT NULL DEFAULT 0,
	same_site           TEXT NOT NULL DEFAULT '',
	path                TEXT NOT NULL DEFAULT '',
	domain              TEXT NOT NULL DEFAULT '',
	max_age             INTEGER NOT NULL DEFAULT 0,
	first_run_id        INTEGER NOT NULL DEFAULT 0,
	last_changed_run_id INTEGER NOT NULL DEFAULT 0,
	PRIMARY KEY (url, name, path, domain)
);

CREATE TABLE IF NOT EXISTS auth_headers (
	name                TEXT NOT NULL,
	bundle_url          TEXT NOT NULL,
	hostname            TEXT NOT NULL DEFAULT '',
	first_run_id        INTEGER NOT NULL DEFAULT 0,
	last_changed_run_id INTEGER NOT NULL DEFAULT 0,
	PRIMARY KEY (name, bundle_url)
);

CREATE TABLE IF NOT EXISTS sinks (
	bundle_url          TEXT NOT NULL,
	name                TEXT NOT NULL,
	receiver            TEXT NOT NULL DEFAULT '',
	preview             TEXT NOT NULL DEFAULT '',
	offset              INTEGER NOT NULL DEFAULT 0,
	hostname            TEXT NOT NULL DEFAULT '',
	first_run_id        INTEGER NOT NULL DEFAULT 0,
	last_changed_run_id INTEGER NOT NULL DEFAULT 0,
	PRIMARY KEY (bundle_url, name, offset)
);

CREATE TABLE IF NOT EXISTS cats (
	url                 TEXT NOT NULL,
	name                TEXT NOT NULL,
	count               INTEGER NOT NULL DEFAULT 0,
	hostname            TEXT NOT NULL DEFAULT '',
	first_run_id        INTEGER NOT NULL DEFAULT 0,
	last_changed_run_id INTEGER NOT NULL DEFAULT 0,
	PRIMARY KEY (url, name)
);

CREATE TABLE IF NOT EXISTS enum_paths (
	hostname            TEXT NOT NULL,
	path                TEXT NOT NULL,
	url                 TEXT NOT NULL,
	kind                TEXT NOT NULL DEFAULT '',
	status_code         INTEGER NOT NULL DEFAULT 0,
	content_type        TEXT NOT NULL DEFAULT '',
	body_bytes          INTEGER NOT NULL DEFAULT 0,
	redirect_to         TEXT NOT NULL DEFAULT '',
	baseline_status     INTEGER NOT NULL DEFAULT 0,
	first_run_id        INTEGER NOT NULL DEFAULT 0,
	last_changed_run_id INTEGER NOT NULL DEFAULT 0,
	PRIMARY KEY (hostname, path)
);

CREATE TABLE IF NOT EXISTS host_ips (
	hostname            TEXT NOT NULL,
	ip                  TEXT NOT NULL,
	first_run_id        INTEGER NOT NULL DEFAULT 0,
	last_changed_run_id INTEGER NOT NULL DEFAULT 0,
	PRIMARY KEY (hostname, ip)
);

CREATE TABLE IF NOT EXISTS cve_origins (
	cve_id              TEXT NOT NULL,
	origin_kind         TEXT NOT NULL,
	origin_key          TEXT NOT NULL,
	product             TEXT NOT NULL,
	version             TEXT NOT NULL DEFAULT '',
	source              TEXT NOT NULL DEFAULT '',
	evidence_url        TEXT NOT NULL DEFAULT '',
	first_run_id        INTEGER NOT NULL DEFAULT 0,
	last_changed_run_id INTEGER NOT NULL DEFAULT 0,
	PRIMARY KEY (cve_id, origin_kind, origin_key, product, version, source)
);

CREATE INDEX IF NOT EXISTS idx_specs_hostname ON specs (hostname);
CREATE INDEX IF NOT EXISTS idx_params_hostname ON params (hostname);
CREATE INDEX IF NOT EXISTS idx_host_tags_hostname ON host_tags (hostname);
CREATE INDEX IF NOT EXISTS idx_page_headers_hostname ON page_headers (hostname);
CREATE INDEX IF NOT EXISTS idx_page_cookies_hostname ON page_cookies (hostname);
CREATE INDEX IF NOT EXISTS idx_id_shapes_hostname ON id_shapes (hostname);
CREATE INDEX IF NOT EXISTS idx_sinks_hostname ON sinks (hostname);
CREATE INDEX IF NOT EXISTS idx_cats_hostname ON cats (hostname);
CREATE INDEX IF NOT EXISTS idx_urls_hostname ON urls (hostname);
CREATE INDEX IF NOT EXISTS idx_js_endpoints_hostname ON js_endpoints (hostname);
CREATE INDEX IF NOT EXISTS idx_js_secrets_hostname ON js_secrets (hostname);
CREATE INDEX IF NOT EXISTS idx_js_source_maps_hostname ON js_source_maps (hostname);
CREATE INDEX IF NOT EXISTS idx_routes_hostname ON routes (hostname);
CREATE INDEX IF NOT EXISTS idx_forms_hostname ON forms (hostname);
CREATE INDEX IF NOT EXISTS idx_custom_fields_hostname ON custom_fields (hostname);
CREATE INDEX IF NOT EXISTS idx_tech_versions_hostname ON tech_versions (hostname);
CREATE INDEX IF NOT EXISTS idx_pulse_results_hostname ON pulse_results (hostname);
CREATE INDEX IF NOT EXISTS idx_spec_routes_hostname ON spec_routes (hostname);
CREATE INDEX IF NOT EXISTS idx_js_bundles_bundle_host ON js_bundles (bundle_host);
CREATE INDEX IF NOT EXISTS idx_host_ips_ip ON host_ips (ip);
CREATE INDEX IF NOT EXISTS idx_cve_origins_origin ON cve_origins (origin_kind, origin_key);
CREATE INDEX IF NOT EXISTS idx_auth_headers_hostname ON auth_headers (hostname);
CREATE INDEX IF NOT EXISTS idx_bundle_deps_hostname ON bundle_deps (hostname);
CREATE INDEX IF NOT EXISTS idx_dns_value ON dns (rtype, value);
CREATE INDEX IF NOT EXISTS idx_crawl_health_ip ON crawl_health (ip);
CREATE INDEX IF NOT EXISTS idx_subdomains_live_run ON subdomains (live_run_id);
CREATE INDEX IF NOT EXISTS idx_urls_first_run ON urls (first_run_id);
CREATE INDEX IF NOT EXISTS idx_urls_changed_run ON urls (last_changed_run_id);
CREATE INDEX IF NOT EXISTS idx_dns_first_run ON dns (first_run_id);
CREATE INDEX IF NOT EXISTS idx_dns_changed_run ON dns (last_changed_run_id);
CREATE INDEX IF NOT EXISTS idx_ip_records_first_run ON ip_records (first_run_id);
CREATE INDEX IF NOT EXISTS idx_ip_records_changed_run ON ip_records (last_changed_run_id);
CREATE INDEX IF NOT EXISTS idx_host_ips_first_run ON host_ips (first_run_id);
CREATE INDEX IF NOT EXISTS idx_host_ips_changed_run ON host_ips (last_changed_run_id);
CREATE INDEX IF NOT EXISTS idx_pages_first_run ON pages (first_run_id);
CREATE INDEX IF NOT EXISTS idx_pages_changed_run ON pages (last_changed_run_id);
CREATE INDEX IF NOT EXISTS idx_docs_first_run ON docs (first_run_id);
CREATE INDEX IF NOT EXISTS idx_docs_changed_run ON docs (last_changed_run_id);
CREATE INDEX IF NOT EXISTS idx_js_bundles_first_run ON js_bundles (first_run_id);
CREATE INDEX IF NOT EXISTS idx_js_bundles_changed_run ON js_bundles (last_changed_run_id);
CREATE INDEX IF NOT EXISTS idx_js_endpoints_first_run ON js_endpoints (first_run_id);
CREATE INDEX IF NOT EXISTS idx_js_endpoints_changed_run ON js_endpoints (last_changed_run_id);
CREATE INDEX IF NOT EXISTS idx_js_secrets_first_run ON js_secrets (first_run_id);
CREATE INDEX IF NOT EXISTS idx_js_secrets_changed_run ON js_secrets (last_changed_run_id);
CREATE INDEX IF NOT EXISTS idx_js_source_maps_first_run ON js_source_maps (first_run_id);
CREATE INDEX IF NOT EXISTS idx_js_source_maps_changed_run ON js_source_maps (last_changed_run_id);
CREATE INDEX IF NOT EXISTS idx_routes_first_run ON routes (first_run_id);
CREATE INDEX IF NOT EXISTS idx_routes_changed_run ON routes (last_changed_run_id);
CREATE INDEX IF NOT EXISTS idx_bundle_deps_first_run ON bundle_deps (first_run_id);
CREATE INDEX IF NOT EXISTS idx_bundle_deps_changed_run ON bundle_deps (last_changed_run_id);
CREATE INDEX IF NOT EXISTS idx_forms_first_run ON forms (first_run_id);
CREATE INDEX IF NOT EXISTS idx_forms_changed_run ON forms (last_changed_run_id);
CREATE INDEX IF NOT EXISTS idx_custom_fields_first_run ON custom_fields (first_run_id);
CREATE INDEX IF NOT EXISTS idx_custom_fields_changed_run ON custom_fields (last_changed_run_id);
CREATE INDEX IF NOT EXISTS idx_tech_versions_first_run ON tech_versions (first_run_id);
CREATE INDEX IF NOT EXISTS idx_tech_versions_changed_run ON tech_versions (last_changed_run_id);
CREATE INDEX IF NOT EXISTS idx_page_headers_first_run ON page_headers (first_run_id);
CREATE INDEX IF NOT EXISTS idx_page_headers_changed_run ON page_headers (last_changed_run_id);
CREATE INDEX IF NOT EXISTS idx_page_cookies_first_run ON page_cookies (first_run_id);
CREATE INDEX IF NOT EXISTS idx_page_cookies_changed_run ON page_cookies (last_changed_run_id);
CREATE INDEX IF NOT EXISTS idx_takeover_first_run ON takeover (first_run_id);
CREATE INDEX IF NOT EXISTS idx_takeover_changed_run ON takeover (last_changed_run_id);
CREATE INDEX IF NOT EXISTS idx_pulse_results_first_run ON pulse_results (first_checked_run_id);
CREATE INDEX IF NOT EXISTS idx_pulse_results_checked_run ON pulse_results (checked_run_id);
CREATE INDEX IF NOT EXISTS idx_specs_first_run ON specs (first_run_id);
CREATE INDEX IF NOT EXISTS idx_specs_changed_run ON specs (last_changed_run_id);
CREATE INDEX IF NOT EXISTS idx_spec_routes_first_run ON spec_routes (first_run_id);
CREATE INDEX IF NOT EXISTS idx_spec_routes_changed_run ON spec_routes (last_changed_run_id);
CREATE INDEX IF NOT EXISTS idx_params_first_run ON params (first_run_id);
CREATE INDEX IF NOT EXISTS idx_params_changed_run ON params (last_changed_run_id);
CREATE INDEX IF NOT EXISTS idx_id_shapes_first_run ON id_shapes (first_run_id);
CREATE INDEX IF NOT EXISTS idx_id_shapes_changed_run ON id_shapes (last_changed_run_id);
CREATE INDEX IF NOT EXISTS idx_host_tags_first_run ON host_tags (first_run_id);
CREATE INDEX IF NOT EXISTS idx_host_tags_changed_run ON host_tags (last_changed_run_id);
CREATE INDEX IF NOT EXISTS idx_auth_headers_first_run ON auth_headers (first_run_id);
CREATE INDEX IF NOT EXISTS idx_auth_headers_changed_run ON auth_headers (last_changed_run_id);
CREATE INDEX IF NOT EXISTS idx_sinks_first_run ON sinks (first_run_id);
CREATE INDEX IF NOT EXISTS idx_sinks_changed_run ON sinks (last_changed_run_id);
CREATE INDEX IF NOT EXISTS idx_cats_first_run ON cats (first_run_id);
CREATE INDEX IF NOT EXISTS idx_cats_changed_run ON cats (last_changed_run_id);
CREATE INDEX IF NOT EXISTS idx_enum_paths_first_run ON enum_paths (first_run_id);
CREATE INDEX IF NOT EXISTS idx_enum_paths_changed_run ON enum_paths (last_changed_run_id);
CREATE INDEX IF NOT EXISTS idx_ports_first_run ON ports (first_run_id);
CREATE INDEX IF NOT EXISTS idx_ports_changed_run ON ports (last_changed_run_id);
CREATE INDEX IF NOT EXISTS idx_cve_origins_first_run ON cve_origins (first_run_id);
CREATE INDEX IF NOT EXISTS idx_cve_origins_changed_run ON cve_origins (last_changed_run_id);
CREATE INDEX IF NOT EXISTS idx_cves_first_run ON cves (first_run_id);
CREATE INDEX IF NOT EXISTS idx_cves_changed_run ON cves (last_changed_run_id);
CREATE INDEX IF NOT EXISTS idx_mail_first_run ON mail (first_run_id);
CREATE INDEX IF NOT EXISTS idx_mail_records_first_run ON mail_records (first_run_id);
`

// migrate applies the embedded schema to a fresh database and upgrades
// an older database in one transaction. A newer schema fails loudly.
func migrate(ctx context.Context, db *sql.DB, domain string) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin schema transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	hasVersion, err := tableExists(ctx, tx, "schema_version")
	if err != nil {
		return err
	}
	if hasVersion {
		current, err := readSchemaVersion(ctx, tx)
		if err != nil {
			return err
		}
		switch {
		case current == schemaVersion:
			return nil
		case current > schemaVersion:
			return fmt.Errorf("database schema version %d is newer than this build's %d",
				current, schemaVersion)
		default:
			if err := upgradeSchemaTx(ctx, tx, domain); err != nil {
				return err
			}
			if err := tx.Commit(); err != nil {
				return fmt.Errorf("commit schema: %w", err)
			}
			return nil
		}
	}
	legacy, err := hasUserTables(ctx, tx)
	if err != nil {
		return err
	}
	if legacy {
		return fmt.Errorf("database uses an unversioned legacy schema; remove the target database")
	}
	if _, err := tx.ExecContext(ctx, schemaSQL); err != nil {
		return fmt.Errorf("applying schema: %w", err)
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO schema_version (version) VALUES (?)`, schemaVersion); err != nil {
		return fmt.Errorf("stamping schema version: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit schema: %w", err)
	}
	return nil
}

type schemaQuerier interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func tableExists(ctx context.Context, q schemaQuerier, table string) (bool, error) {
	var name string
	err := q.QueryRowContext(ctx,
		`SELECT name FROM sqlite_master WHERE type = 'table' AND name = ?`, table).Scan(&name)
	if err == sql.ErrNoRows {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("checking %s table: %w", table, err)
	}
	return true, nil
}

func hasUserTables(ctx context.Context, q schemaQuerier) (bool, error) {
	var count int
	err := q.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'`).Scan(&count)
	if err != nil {
		return false, fmt.Errorf("listing schema tables: %w", err)
	}
	return count > 0, nil
}

func columnExists(ctx context.Context, q schemaQuerier, table, column string) (bool, error) {
	exists, err := tableExists(ctx, q, table)
	if err != nil || !exists {
		return false, err
	}
	//nolint:gosec // table names are fixed schema constants.
	rows, err := q.QueryContext(ctx, fmt.Sprintf(`PRAGMA table_info(%s)`, table))
	if err != nil {
		return false, fmt.Errorf("inspecting %s: %w", table, err)
	}
	defer rows.Close()
	for rows.Next() {
		var cid int
		var name, colType string
		var notNull, pk int
		var defaultValue any
		if err := rows.Scan(&cid, &name, &colType, &notNull, &defaultValue, &pk); err != nil {
			return false, fmt.Errorf("scanning %s columns: %w", table, err)
		}
		if name == column {
			return true, nil
		}
	}
	if err := rows.Err(); err != nil {
		return false, fmt.Errorf("iterating %s columns: %w", table, err)
	}
	return false, nil
}

// readSchemaVersion reads the single version row.
func readSchemaVersion(ctx context.Context, q schemaQuerier) (int, error) {
	var count int
	if err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM schema_version`).Scan(&count); err != nil {
		return 0, fmt.Errorf("reading schema version: %w", err)
	}
	if count != 1 {
		return 0, fmt.Errorf("schema_version has %d rows, want 1", count)
	}
	var current int
	if err := q.QueryRowContext(ctx, `SELECT version FROM schema_version`).Scan(&current); err != nil {
		return 0, fmt.Errorf("reading schema version: %w", err)
	}
	return current, nil
}

// verifySchemaVersion reads the stored schema version and refuses any
// version this build does not carry exactly or a duplicated version row.
func verifySchemaVersion(ctx context.Context, db *sql.DB) error {
	current, err := readSchemaVersion(ctx, db)
	if err != nil {
		return err
	}
	if current != schemaVersion {
		return fmt.Errorf("database schema version %d does not match this build's %d",
			current, schemaVersion)
	}
	return nil
}

// upgradeSchemaTx brings any older database up to schemaVersion inside
// a transaction: columns gained over time, data backfills and reshapes,
// then the canonical tables and indexes.
func upgradeSchemaTx(ctx context.Context, tx *sql.Tx, domain string) error {
	if err := applyLegacyColumns(ctx, tx); err != nil {
		return err
	}
	if err := applyV8Columns(ctx, tx); err != nil {
		return err
	}
	if err := migrateLogEvents(ctx, tx, domain); err != nil {
		return err
	}
	if err := backfillHostnames(ctx, tx); err != nil {
		return err
	}
	if err := backfillStamps(ctx, tx); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, schemaSQL); err != nil {
		return fmt.Errorf("applying schema: %w", err)
	}
	if err := backfillHostIPs(ctx, tx); err != nil {
		return err
	}
	if err := restampSchemaVersion(ctx, tx); err != nil {
		return err
	}
	return nil
}

// provenanceStamps is the table/column pairs of the run-stamp columns
// added before schema version 8.
var provenanceStamps = []struct{ table, column string }{
	{"subdomains", "first_run_id"},
	{"subdomains", "live_run_id"},
	{"pages", "first_run_id"},
	{"pages", "last_changed_run_id"},
	{"js_bundles", "first_run_id"},
	{"js_bundles", "last_changed_run_id"},
	{"js_endpoints", "first_run_id"},
	{"js_secrets", "first_run_id"},
	{"takeover", "first_run_id"},
	{"takeover", "last_changed_run_id"},
	{"pulse_results", "checked_run_id"},
	{"pulse_results", "first_checked_run_id"},
}

func applyLegacyColumns(ctx context.Context, q schemaQuerier) error {
	columns := []struct{ table, column, alter string }{
		{"ip_records", "hosting", `ALTER TABLE ip_records ADD COLUMN hosting TEXT NOT NULL DEFAULT ''`},
		{"js_secrets", "confidence", `ALTER TABLE js_secrets ADD COLUMN confidence TEXT NOT NULL DEFAULT ''`},
		{"js_bundles", "blob_hash", `ALTER TABLE js_bundles ADD COLUMN blob_hash TEXT NOT NULL DEFAULT ''`},
		{"js_bundles", "size_bytes", `ALTER TABLE js_bundles ADD COLUMN size_bytes INTEGER NOT NULL DEFAULT 0`},
		{"js_source_maps", "blob_hash", `ALTER TABLE js_source_maps ADD COLUMN blob_hash TEXT NOT NULL DEFAULT ''`},
		{"js_source_maps", "size_bytes", `ALTER TABLE js_source_maps ADD COLUMN size_bytes INTEGER NOT NULL DEFAULT 0`},
		{"runs", "done", `ALTER TABLE runs ADD COLUMN done INTEGER NOT NULL DEFAULT 0`},
		{"runs", "total", `ALTER TABLE runs ADD COLUMN total INTEGER NOT NULL DEFAULT 0`},
		{"pulse_results", "previous_classification",
			`ALTER TABLE pulse_results ADD COLUMN previous_classification TEXT NOT NULL DEFAULT ''`},
		{"subdomains", "resolution", `ALTER TABLE subdomains ADD COLUMN resolution TEXT NOT NULL DEFAULT ''`},
		{"pages", "denial_shape", `ALTER TABLE pages ADD COLUMN denial_shape TEXT NOT NULL DEFAULT ''`},
		{"pages", "rendered", `ALTER TABLE pages ADD COLUMN rendered INTEGER NOT NULL DEFAULT 0`},
		{"mail", "first_run_id", `ALTER TABLE mail ADD COLUMN first_run_id INTEGER NOT NULL DEFAULT 0`},
		{"mail_records", "first_run_id", `ALTER TABLE mail_records ADD COLUMN first_run_id INTEGER NOT NULL DEFAULT 0`},
		{"pulse_results", "denial_shape", `ALTER TABLE pulse_results ADD COLUMN denial_shape TEXT NOT NULL DEFAULT ''`},
		{"log_events", "source", `ALTER TABLE log_events ADD COLUMN source TEXT NOT NULL DEFAULT 'server'`},
		{"log_events", "phase", `ALTER TABLE log_events ADD COLUMN phase TEXT NOT NULL DEFAULT ''`},
		{"log_events", "scope", `ALTER TABLE log_events ADD COLUMN scope TEXT NOT NULL DEFAULT ''`},
		{"log_events", "refs", `ALTER TABLE log_events ADD COLUMN refs TEXT NOT NULL DEFAULT ''`},
	}
	for _, col := range columns {
		if err := ensureColumn(ctx, q, col.table, col.column, col.alter); err != nil {
			return err
		}
	}
	for _, col := range provenanceStamps {
		alter := fmt.Sprintf(`ALTER TABLE %s ADD COLUMN %s INTEGER NOT NULL DEFAULT 0`, col.table, col.column)
		if err := ensureColumn(ctx, q, col.table, col.column, alter); err != nil {
			return err
		}
	}
	return nil
}

func applyV8Columns(ctx context.Context, q schemaQuerier) error {
	columns := []struct{ table, column, alter string }{
		{"host_tags", "last_changed_run_id",
			`ALTER TABLE host_tags ADD COLUMN last_changed_run_id INTEGER NOT NULL DEFAULT 0`},
		{"params", "last_changed_run_id",
			`ALTER TABLE params ADD COLUMN last_changed_run_id INTEGER NOT NULL DEFAULT 0`},
		{"id_shapes", "last_changed_run_id",
			`ALTER TABLE id_shapes ADD COLUMN last_changed_run_id INTEGER NOT NULL DEFAULT 0`},
		{"auth_headers", "last_changed_run_id",
			`ALTER TABLE auth_headers ADD COLUMN last_changed_run_id INTEGER NOT NULL DEFAULT 0`},
		{"bundle_deps", "first_run_id", `ALTER TABLE bundle_deps ADD COLUMN first_run_id INTEGER NOT NULL DEFAULT 0`},
		{"bundle_deps", "last_changed_run_id",
			`ALTER TABLE bundle_deps ADD COLUMN last_changed_run_id INTEGER NOT NULL DEFAULT 0`},
		{"cats", "last_changed_run_id",
			`ALTER TABLE cats ADD COLUMN last_changed_run_id INTEGER NOT NULL DEFAULT 0`},
		{"crawl_health", "previous_outcome",
			`ALTER TABLE crawl_health ADD COLUMN previous_outcome TEXT NOT NULL DEFAULT ''`},
		{"custom_fields", "hostname", `ALTER TABLE custom_fields ADD COLUMN hostname TEXT NOT NULL DEFAULT ''`},
		{"custom_fields", "first_run_id",
			`ALTER TABLE custom_fields ADD COLUMN first_run_id INTEGER NOT NULL DEFAULT 0`},
		{"custom_fields", "last_changed_run_id",
			`ALTER TABLE custom_fields ADD COLUMN last_changed_run_id INTEGER NOT NULL DEFAULT 0`},
		{"cves", "first_run_id", `ALTER TABLE cves ADD COLUMN first_run_id INTEGER NOT NULL DEFAULT 0`},
		{"cves", "last_changed_run_id",
			`ALTER TABLE cves ADD COLUMN last_changed_run_id INTEGER NOT NULL DEFAULT 0`},
		{"dns", "first_run_id", `ALTER TABLE dns ADD COLUMN first_run_id INTEGER NOT NULL DEFAULT 0`},
		{"dns", "last_changed_run_id",
			`ALTER TABLE dns ADD COLUMN last_changed_run_id INTEGER NOT NULL DEFAULT 0`},
		{"docs", "first_run_id", `ALTER TABLE docs ADD COLUMN first_run_id INTEGER NOT NULL DEFAULT 0`},
		{"docs", "last_changed_run_id",
			`ALTER TABLE docs ADD COLUMN last_changed_run_id INTEGER NOT NULL DEFAULT 0`},
		{"enum_paths", "last_changed_run_id",
			`ALTER TABLE enum_paths ADD COLUMN last_changed_run_id INTEGER NOT NULL DEFAULT 0`},
		{"forms", "hostname", `ALTER TABLE forms ADD COLUMN hostname TEXT NOT NULL DEFAULT ''`},
		{"forms", "first_run_id", `ALTER TABLE forms ADD COLUMN first_run_id INTEGER NOT NULL DEFAULT 0`},
		{"forms", "last_changed_run_id",
			`ALTER TABLE forms ADD COLUMN last_changed_run_id INTEGER NOT NULL DEFAULT 0`},
		{"ip_records", "first_run_id", `ALTER TABLE ip_records ADD COLUMN first_run_id INTEGER NOT NULL DEFAULT 0`},
		{"ip_records", "last_changed_run_id",
			`ALTER TABLE ip_records ADD COLUMN last_changed_run_id INTEGER NOT NULL DEFAULT 0`},
		{"js_endpoints", "hostname", `ALTER TABLE js_endpoints ADD COLUMN hostname TEXT NOT NULL DEFAULT ''`},
		{"js_endpoints", "last_changed_run_id",
			`ALTER TABLE js_endpoints ADD COLUMN last_changed_run_id INTEGER NOT NULL DEFAULT 0`},
		{"js_secrets", "hostname", `ALTER TABLE js_secrets ADD COLUMN hostname TEXT NOT NULL DEFAULT ''`},
		{"js_secrets", "last_changed_run_id",
			`ALTER TABLE js_secrets ADD COLUMN last_changed_run_id INTEGER NOT NULL DEFAULT 0`},
		{"js_source_maps", "hostname", `ALTER TABLE js_source_maps ADD COLUMN hostname TEXT NOT NULL DEFAULT ''`},
		{"js_source_maps", "first_run_id",
			`ALTER TABLE js_source_maps ADD COLUMN first_run_id INTEGER NOT NULL DEFAULT 0`},
		{"js_source_maps", "last_changed_run_id",
			`ALTER TABLE js_source_maps ADD COLUMN last_changed_run_id INTEGER NOT NULL DEFAULT 0`},
		{"page_cookies", "last_changed_run_id",
			`ALTER TABLE page_cookies ADD COLUMN last_changed_run_id INTEGER NOT NULL DEFAULT 0`},
		{"page_headers", "last_changed_run_id",
			`ALTER TABLE page_headers ADD COLUMN last_changed_run_id INTEGER NOT NULL DEFAULT 0`},
		{"ports", "first_run_id", `ALTER TABLE ports ADD COLUMN first_run_id INTEGER NOT NULL DEFAULT 0`},
		{"ports", "last_changed_run_id",
			`ALTER TABLE ports ADD COLUMN last_changed_run_id INTEGER NOT NULL DEFAULT 0`},
		{"pulse_results", "hostname", `ALTER TABLE pulse_results ADD COLUMN hostname TEXT NOT NULL DEFAULT ''`},
		{"routes", "hostname", `ALTER TABLE routes ADD COLUMN hostname TEXT NOT NULL DEFAULT ''`},
		{"routes", "first_run_id", `ALTER TABLE routes ADD COLUMN first_run_id INTEGER NOT NULL DEFAULT 0`},
		{"routes", "last_changed_run_id",
			`ALTER TABLE routes ADD COLUMN last_changed_run_id INTEGER NOT NULL DEFAULT 0`},
		{"sinks", "last_changed_run_id",
			`ALTER TABLE sinks ADD COLUMN last_changed_run_id INTEGER NOT NULL DEFAULT 0`},
		{"spec_routes", "hostname", `ALTER TABLE spec_routes ADD COLUMN hostname TEXT NOT NULL DEFAULT ''`},
		{"spec_routes", "last_changed_run_id",
			`ALTER TABLE spec_routes ADD COLUMN last_changed_run_id INTEGER NOT NULL DEFAULT 0`},
		{"specs", "last_changed_run_id",
			`ALTER TABLE specs ADD COLUMN last_changed_run_id INTEGER NOT NULL DEFAULT 0`},
		{"tech_versions", "hostname", `ALTER TABLE tech_versions ADD COLUMN hostname TEXT NOT NULL DEFAULT ''`},
		{"tech_versions", "first_run_id",
			`ALTER TABLE tech_versions ADD COLUMN first_run_id INTEGER NOT NULL DEFAULT 0`},
		{"tech_versions", "last_changed_run_id",
			`ALTER TABLE tech_versions ADD COLUMN last_changed_run_id INTEGER NOT NULL DEFAULT 0`},
		{"urls", "hostname", `ALTER TABLE urls ADD COLUMN hostname TEXT NOT NULL DEFAULT ''`},
		{"urls", "first_run_id", `ALTER TABLE urls ADD COLUMN first_run_id INTEGER NOT NULL DEFAULT 0`},
		{"urls", "last_changed_run_id",
			`ALTER TABLE urls ADD COLUMN last_changed_run_id INTEGER NOT NULL DEFAULT 0`},
	}
	for _, col := range columns {
		if err := ensureColumn(ctx, q, col.table, col.column, col.alter); err != nil {
			return err
		}
	}
	return nil
}

// migrateLogEvents folds the old stage and level columns into the
// event envelope the server log query reads, derives missing scopes,
// and rebuilds the table without the dropped columns.
func migrateLogEvents(ctx context.Context, tx *sql.Tx, domain string) error {
	exists, err := tableExists(ctx, tx, "log_events")
	if err != nil || !exists {
		return err
	}
	hasStage, err := columnExists(ctx, tx, "log_events", "stage")
	if err != nil {
		return err
	}
	hasLevel, err := columnExists(ctx, tx, "log_events", "level")
	if err != nil {
		return err
	}
	if hasStage && hasLevel {
		_, err = tx.ExecContext(ctx, `UPDATE log_events
			SET phase = 'scout',
			    event = CASE WHEN event LIKE '[run %' THEN event
			                 ELSE '[run ' || run_id || '] [' ||
			                      lower(trim(stage)) || '] [' ||
			                      lower(trim(level)) || '] ' || trim(event) END
			WHERE source = 'server'`)
		if err != nil {
			return fmt.Errorf("folding log events: %w", err)
		}
	}
	_, err = tx.ExecContext(ctx,
		`UPDATE log_events SET phase = 'scout' WHERE source = 'server' AND phase = ''`)
	if err != nil {
		return fmt.Errorf("stamping log phases: %w", err)
	}
	if err := backfillLogScopes(ctx, tx, domain); err != nil {
		return err
	}
	if !hasStage && !hasLevel {
		return nil
	}
	_, err = tx.ExecContext(ctx, `CREATE TABLE log_events_v8 (
		event_id INTEGER PRIMARY KEY AUTOINCREMENT,
		run_id   INTEGER NOT NULL,
		ts       TEXT NOT NULL,
		host     TEXT NOT NULL DEFAULT '',
		event    TEXT NOT NULL,
		detail   TEXT NOT NULL DEFAULT '',
		source   TEXT NOT NULL DEFAULT 'server',
		phase    TEXT NOT NULL DEFAULT '',
		scope    TEXT NOT NULL DEFAULT '',
		refs     TEXT NOT NULL DEFAULT '[]'
	)`)
	if err != nil {
		return fmt.Errorf("creating new log_events: %w", err)
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO log_events_v8
		(event_id, run_id, ts, host, event, detail, source, phase, scope, refs)
		SELECT event_id, run_id, ts, host, event, detail, source, phase, scope,
		       CASE WHEN refs = '' THEN '[]' ELSE refs END
		FROM log_events`)
	if err != nil {
		return fmt.Errorf("copying log events: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DROP TABLE log_events`); err != nil {
		return fmt.Errorf("dropping old log_events: %w", err)
	}
	if _, err := tx.ExecContext(ctx,
		`ALTER TABLE log_events_v8 RENAME TO log_events`); err != nil {
		return fmt.Errorf("renaming log_events: %w", err)
	}
	return nil
}

func backfillLogScopes(ctx context.Context, tx *sql.Tx, domain string) error {
	matcher, err := migrationScopeMatcher(ctx, tx, domain)
	if err != nil {
		return err
	}
	rows, err := tx.QueryContext(ctx,
		`SELECT event_id, host FROM log_events WHERE scope = ''`)
	if err != nil {
		return fmt.Errorf("reading log scopes: %w", err)
	}
	type pending struct {
		id   int64
		host string
	}
	var pendingRows []pending
	for rows.Next() {
		var row pending
		if err := rows.Scan(&row.id, &row.host); err != nil {
			_ = rows.Close()
			return fmt.Errorf("scanning log scopes: %w", err)
		}
		pendingRows = append(pendingRows, row)
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("closing log scopes: %w", err)
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("iterating log scopes: %w", err)
	}
	for _, row := range pendingRows {
		verdict := logScopeVerdict(matcher, row.host)
		if _, err := tx.ExecContext(ctx,
			`UPDATE log_events SET scope = ? WHERE event_id = ?`, verdict, row.id); err != nil {
			return fmt.Errorf("stamping log scope: %w", err)
		}
	}
	return nil
}

func migrationScopeMatcher(ctx context.Context, q schemaQuerier, domain string) (scope.Matcher, error) {
	apex, err := scope.ApexDomain(domain)
	if err != nil {
		return scope.Matcher{}, fmt.Errorf("scope apex: %w", err)
	}
	var includes, excludes []string
	exists, err := tableExists(ctx, q, "scope")
	if err != nil {
		return scope.Matcher{}, err
	}
	if exists {
		rows, err := q.QueryContext(ctx, `SELECT entry, mode FROM scope`)
		if err != nil {
			return scope.Matcher{}, fmt.Errorf("reading stored scope: %w", err)
		}
		for rows.Next() {
			var entry, mode string
			if err := rows.Scan(&entry, &mode); err != nil {
				_ = rows.Close()
				return scope.Matcher{}, fmt.Errorf("scanning stored scope: %w", err)
			}
			if mode == string(scope.ModeExclude) {
				excludes = append(excludes, entry)
				continue
			}
			includes = append(includes, entry)
		}
		if err := rows.Close(); err != nil {
			return scope.Matcher{}, fmt.Errorf("closing stored scope: %w", err)
		}
		if err := rows.Err(); err != nil {
			return scope.Matcher{}, fmt.Errorf("iterating stored scope: %w", err)
		}
	}
	matcher, err := scope.Parse(includes, excludes, apex)
	if err != nil {
		return scope.Matcher{}, fmt.Errorf("stored scope: %w", err)
	}
	return matcher, nil
}

// backfillHostnames fills the new hostname columns from the URL
// columns older rows already carry.
func backfillHostnames(ctx context.Context, tx *sql.Tx) error {
	sources := []struct{ table, source string }{
		{"urls", "url"},
		{"js_endpoints", "bundle_url"},
		{"js_secrets", "bundle_url"},
		{"js_source_maps", "bundle_url"},
		{"routes", "bundle_url"},
		{"forms", "page_url"},
		{"custom_fields", "source_url"},
		{"tech_versions", "source_url"},
		{"pulse_results", "url"},
	}
	for _, item := range sources {
		if err := backfillHostnameColumn(ctx, tx, item.table, item.source); err != nil {
			return err
		}
	}
	exists, err := tableExists(ctx, tx, "spec_routes")
	if err != nil {
		return err
	}
	if !exists {
		return nil
	}
	specsExist, err := tableExists(ctx, tx, "specs")
	if err != nil {
		return err
	}
	if specsExist {
		_, err = tx.ExecContext(ctx, `UPDATE spec_routes
			SET hostname = COALESCE(
				(SELECT hostname FROM specs WHERE specs.url = spec_routes.spec_url), '')
			WHERE hostname = ''`)
		if err != nil {
			return fmt.Errorf("backfilling spec_routes hostnames: %w", err)
		}
	}
	return backfillHostnameColumn(ctx, tx, "spec_routes", "spec_url")
}

func backfillHostnameColumn(ctx context.Context, tx *sql.Tx, table, source string) error {
	exists, err := tableExists(ctx, tx, table)
	if err != nil {
		return err
	}
	if !exists {
		return nil
	}
	//nolint:gosec // table and column names are fixed schema identifiers.
	query := fmt.Sprintf(`SELECT rowid, %s FROM %s WHERE hostname = ''`, source, table)
	rows, err := tx.QueryContext(ctx, query)
	if err != nil {
		return fmt.Errorf("reading %s hostnames: %w", table, err)
	}
	type pending struct {
		rowid int64
		raw   string
	}
	var pendingRows []pending
	for rows.Next() {
		var row pending
		if err := rows.Scan(&row.rowid, &row.raw); err != nil {
			_ = rows.Close()
			return fmt.Errorf("scanning %s hostnames: %w", table, err)
		}
		pendingRows = append(pendingRows, row)
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("closing %s hostnames: %w", table, err)
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("iterating %s hostnames: %w", table, err)
	}
	for _, row := range pendingRows {
		host := urlHost(row.raw)
		if host == "" {
			continue
		}
		update := fmt.Sprintf(`UPDATE %s SET hostname = ? WHERE rowid = ?`, table) //nolint:gosec // fixed schema identifier.
		if _, err := tx.ExecContext(ctx, update, host, row.rowid); err != nil {
			return fmt.Errorf("backfilling %s hostnames: %w", table, err)
		}
	}
	return nil
}

// backfillStamps anchors the new change stamps at the existing first
// stamp so migrated rows stay out of later deltas until they change.
func backfillStamps(ctx context.Context, tx *sql.Tx) error {
	tables := []string{
		"auth_headers", "bundle_deps", "cats", "custom_fields", "cves", "dns",
		"docs", "enum_paths", "forms", "host_tags", "id_shapes", "ip_records",
		"js_endpoints", "js_secrets", "js_source_maps", "page_cookies", "page_headers",
		"params", "ports", "routes", "sinks", "spec_routes", "specs", "tech_versions", "urls",
	}
	for _, table := range tables {
		exists, err := tableExists(ctx, tx, table)
		if err != nil {
			return err
		}
		if !exists {
			continue
		}
		query := fmt.Sprintf(`UPDATE %s SET last_changed_run_id = first_run_id
			WHERE last_changed_run_id = 0 AND first_run_id <> 0`, table) //nolint:gosec // fixed schema identifier.
		if _, err := tx.ExecContext(ctx, query); err != nil {
			return fmt.Errorf("backfilling %s stamps: %w", table, err)
		}
	}
	return nil
}

// backfillHostIPs normalizes the packed subdomain addresses into the
// new host_ips table.
func backfillHostIPs(ctx context.Context, tx *sql.Tx) error {
	exists, err := tableExists(ctx, tx, "subdomains")
	if err != nil {
		return err
	}
	if !exists {
		return nil
	}
	rows, err := tx.QueryContext(ctx,
		`SELECT hostname, ips, first_run_id, live_run_id FROM subdomains WHERE ips <> ''`)
	if err != nil {
		return fmt.Errorf("reading subdomain ips: %w", err)
	}
	type pending struct {
		hostname string
		ips      string
		first    int64
		live     int64
	}
	var pendingRows []pending
	for rows.Next() {
		var row pending
		if err := rows.Scan(&row.hostname, &row.ips, &row.first, &row.live); err != nil {
			_ = rows.Close()
			return fmt.Errorf("scanning subdomain ips: %w", err)
		}
		pendingRows = append(pendingRows, row)
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("closing subdomain ips: %w", err)
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("iterating subdomain ips: %w", err)
	}
	for _, row := range pendingRows {
		changed := row.live
		if changed == 0 {
			changed = row.first
		}
		for _, ip := range splitPack(row.ips) {
			if ip == "" {
				continue
			}
			if _, err := tx.ExecContext(ctx,
				`INSERT OR IGNORE INTO host_ips
				   (hostname, ip, first_run_id, last_changed_run_id)
				 VALUES (?, ?, ?, ?)`,
				row.hostname, ip, row.first, changed); err != nil {
				return fmt.Errorf("backfilling host ips: %w", err)
			}
		}
	}
	return nil
}

func restampSchemaVersion(ctx context.Context, tx *sql.Tx) error {
	if _, err := tx.ExecContext(ctx, `DROP TABLE IF EXISTS schema_version_v8`); err != nil {
		return fmt.Errorf("resetting schema_version: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `CREATE TABLE schema_version_v8 (
		version INTEGER PRIMARY KEY CHECK (version > 0)
	)`); err != nil {
		return fmt.Errorf("creating schema_version: %w", err)
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO schema_version_v8 (version) VALUES (?)`, schemaVersion); err != nil {
		return fmt.Errorf("stamping schema version: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DROP TABLE schema_version`); err != nil {
		return fmt.Errorf("dropping old schema_version: %w", err)
	}
	if _, err := tx.ExecContext(ctx,
		`ALTER TABLE schema_version_v8 RENAME TO schema_version`); err != nil {
		return fmt.Errorf("renaming schema_version: %w", err)
	}
	return nil
}

// ensureColumn runs the ALTER when the column is missing, silently
// skipping databases that already carry it or lack the table.
func ensureColumn(ctx context.Context, q schemaQuerier, table, column, alter string) error {
	tablePresent, err := tableExists(ctx, q, table)
	if err != nil || !tablePresent {
		return err
	}
	exists, err := columnExists(ctx, q, table, column)
	if err != nil {
		return err
	}
	if exists {
		return nil
	}
	if _, err := q.ExecContext(ctx, alter); err != nil {
		return fmt.Errorf("adding %s.%s: %w", table, column, err)
	}
	return nil
}

// joinPack serializes a string slice into the pipe-joined form the
// TEXT columns use. A literal backslash doubles first, then a pipe
// escapes as \p, so every packed value round-trips.
func joinPack(values []string) string {
	escaped := make([]string, len(values))
	for i, value := range values {
		value = strings.ReplaceAll(value, `\`, `\\`)
		escaped[i] = strings.ReplaceAll(value, "|", `\p`)
	}
	return strings.Join(escaped, "|")
}

// splitPack reverses joinPack. The escape scan walks the string so
// \\ decodes as a backslash before \p can misread it.
func splitPack(packed string) []string {
	if packed == "" {
		return nil
	}
	parts := strings.Split(packed, "|")
	for i, part := range parts {
		parts[i] = unescapePack(part)
	}
	return parts
}

func unescapePack(s string) string {
	if !strings.ContainsRune(s, '\\') {
		return s
	}
	var builder strings.Builder
	builder.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			switch s[i+1] {
			case 'p':
				builder.WriteByte('|')
				i++
				continue
			case '\\':
				builder.WriteByte('\\')
				i++
				continue
			}
		}
		builder.WriteByte(s[i])
	}
	return builder.String()
}
