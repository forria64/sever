package store

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
)

// schemaVersion is the current store schema version.
const schemaVersion = 6

const schemaSQL = `
CREATE TABLE IF NOT EXISTS schema_version (
	version INTEGER NOT NULL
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
	first_seen  TEXT NOT NULL,
	first_run_id INTEGER NOT NULL DEFAULT 0,
	live_run_id  INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS urls (
	url     TEXT PRIMARY KEY,
	sources TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS dns (
	owner TEXT NOT NULL,
	rtype TEXT NOT NULL,
	value TEXT NOT NULL,
	ttl   INTEGER NOT NULL DEFAULT 0,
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
	internetdb_tags     TEXT NOT NULL DEFAULT '',
	hosting             TEXT NOT NULL DEFAULT ''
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
	rendered                 INTEGER NOT NULL DEFAULT 0,
	first_run_id             INTEGER NOT NULL DEFAULT 0,
	last_changed_run_id      INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_pages_hostname ON pages (hostname);

CREATE TABLE IF NOT EXISTS docs (
	hostname    TEXT NOT NULL,
	url         TEXT NOT NULL,
	doc_type    TEXT NOT NULL,
	status_code INTEGER NOT NULL DEFAULT 0,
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
	endpoint     TEXT NOT NULL,
	bundle_url   TEXT NOT NULL,
	in_scope     INTEGER NOT NULL DEFAULT 0,
	first_run_id INTEGER NOT NULL DEFAULT 0,
	PRIMARY KEY (endpoint, bundle_url)
);

CREATE TABLE IF NOT EXISTS js_secrets (
	label       TEXT NOT NULL,
	preview     TEXT NOT NULL,
	bundle_url  TEXT NOT NULL,
	confidence  TEXT NOT NULL DEFAULT '',
	first_run_id INTEGER NOT NULL DEFAULT 0,
	PRIMARY KEY (label, preview, bundle_url)
);

CREATE TABLE IF NOT EXISTS js_source_maps (
	bundle_url    TEXT PRIMARY KEY,
	map_url       TEXT NOT NULL DEFAULT '',
	status_code   INTEGER NOT NULL DEFAULT 0,
	source_count  INTEGER NOT NULL DEFAULT 0,
	secret_labels TEXT NOT NULL DEFAULT '',
	blob_hash     TEXT NOT NULL DEFAULT '',
	size_bytes    INTEGER NOT NULL DEFAULT 0,
	error         TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS routes (
	route      TEXT NOT NULL,
	params     TEXT NOT NULL DEFAULT '',
	bundle_url TEXT NOT NULL,
	framework  TEXT NOT NULL DEFAULT '',
	PRIMARY KEY (route, bundle_url)
);

CREATE TABLE IF NOT EXISTS bundle_deps (
	package        TEXT NOT NULL,
	pinned_version TEXT NOT NULL DEFAULT '',
	bundle_url     TEXT NOT NULL,
	hostname       TEXT NOT NULL DEFAULT '',
	provenance     TEXT NOT NULL DEFAULT '',
	PRIMARY KEY (package, bundle_url)
);

CREATE TABLE IF NOT EXISTS forms (
	page_url TEXT NOT NULL,
	action   TEXT NOT NULL DEFAULT '',
	method   TEXT NOT NULL DEFAULT '',
	enctype  TEXT NOT NULL DEFAULT '',
	fields   TEXT NOT NULL DEFAULT '',
	PRIMARY KEY (page_url, action, method)
);

CREATE TABLE IF NOT EXISTS custom_fields (
	name       TEXT NOT NULL,
	value      TEXT NOT NULL,
	part       TEXT NOT NULL DEFAULT '',
	source_url TEXT NOT NULL,
	PRIMARY KEY (name, value, source_url)
);

CREATE TABLE IF NOT EXISTS tech_versions (
	product    TEXT NOT NULL,
	version    TEXT NOT NULL,
	source     TEXT NOT NULL,
	source_url TEXT NOT NULL DEFAULT '',
	PRIMARY KEY (product, version, source, source_url)
);

CREATE TABLE IF NOT EXISTS pulse_results (
	url                     TEXT PRIMARY KEY,
	classification          TEXT NOT NULL,
	status_code             INTEGER NOT NULL DEFAULT 0,
	title                   TEXT NOT NULL DEFAULT '',
	final_url               TEXT NOT NULL DEFAULT '',
	checked_at              TEXT NOT NULL,
	checked_run_id          INTEGER NOT NULL DEFAULT 0,
	first_checked_run_id    INTEGER NOT NULL DEFAULT 0,
	previous_classification TEXT NOT NULL DEFAULT ''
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
	ip        TEXT NOT NULL,
	port      INTEGER NOT NULL,
	proto     TEXT NOT NULL,
	state     TEXT NOT NULL,
	service   TEXT NOT NULL DEFAULT '',
	product   TEXT NOT NULL DEFAULT '',
	version   TEXT NOT NULL DEFAULT '',
	hostnames TEXT NOT NULL DEFAULT '',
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
	cve_id           TEXT NOT NULL,
	sources          TEXT NOT NULL,
	published        TEXT NOT NULL DEFAULT '',
	cvss             REAL NOT NULL DEFAULT 0,
	kev              INTEGER NOT NULL DEFAULT 0,
	epss             REAL NOT NULL DEFAULT 0,
	npms_score       REAL NOT NULL DEFAULT 0,
	description      TEXT NOT NULL DEFAULT '',
	matched_packages TEXT NOT NULL DEFAULT '',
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
	stage    TEXT NOT NULL,
	level    TEXT NOT NULL,
	host     TEXT NOT NULL DEFAULT '',
	event    TEXT NOT NULL,
	detail   TEXT NOT NULL DEFAULT '',
	source   TEXT NOT NULL DEFAULT 'server',
	phase    TEXT NOT NULL DEFAULT '',
	scope    TEXT NOT NULL DEFAULT '',
	refs     TEXT NOT NULL DEFAULT ''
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
	hostname     TEXT NOT NULL,
	url          TEXT NOT NULL,
	kind         TEXT NOT NULL,
	format       TEXT NOT NULL DEFAULT '',
	spec_version TEXT NOT NULL DEFAULT '',
	api_version  TEXT NOT NULL DEFAULT '',
	status_code  INTEGER NOT NULL DEFAULT 0,
	title        TEXT NOT NULL DEFAULT '',
	route_count  INTEGER NOT NULL DEFAULT 0,
	server_count INTEGER NOT NULL DEFAULT 0,
	first_run_id INTEGER NOT NULL DEFAULT 0,
	PRIMARY KEY (url)
);

CREATE TABLE IF NOT EXISTS spec_routes (
	spec_url     TEXT NOT NULL,
	route        TEXT NOT NULL,
	method       TEXT NOT NULL,
	params       TEXT NOT NULL DEFAULT '',
	auth         TEXT NOT NULL DEFAULT '',
	first_run_id INTEGER NOT NULL DEFAULT 0,
	PRIMARY KEY (spec_url, route, method)
);

CREATE TABLE IF NOT EXISTS params (
	name         TEXT NOT NULL,
	location     TEXT NOT NULL,
	hostname     TEXT NOT NULL DEFAULT '',
	source_url   TEXT NOT NULL,
	first_run_id INTEGER NOT NULL DEFAULT 0,
	PRIMARY KEY (name, location, source_url)
);

CREATE TABLE IF NOT EXISTS id_shapes (
	shape        TEXT NOT NULL,
	prefix       TEXT NOT NULL DEFAULT '',
	hostname     TEXT NOT NULL DEFAULT '',
	source_url   TEXT NOT NULL,
	first_run_id INTEGER NOT NULL DEFAULT 0,
	PRIMARY KEY (shape, prefix, source_url)
);

CREATE TABLE IF NOT EXISTS host_tags (
	hostname     TEXT NOT NULL,
	tag          TEXT NOT NULL,
	source       TEXT NOT NULL,
	first_run_id INTEGER NOT NULL DEFAULT 0,
	PRIMARY KEY (hostname, tag, source)
);

CREATE TABLE IF NOT EXISTS page_headers (
	url          TEXT NOT NULL,
	hostname     TEXT NOT NULL DEFAULT '',
	name         TEXT NOT NULL,
	value        TEXT NOT NULL DEFAULT '',
	first_run_id INTEGER NOT NULL DEFAULT 0,
	PRIMARY KEY (url, name)
);

CREATE TABLE IF NOT EXISTS page_cookies (
	url          TEXT NOT NULL,
	hostname     TEXT NOT NULL DEFAULT '',
	name         TEXT NOT NULL,
	http_only    INTEGER NOT NULL DEFAULT 0,
	secure       INTEGER NOT NULL DEFAULT 0,
	same_site    TEXT NOT NULL DEFAULT '',
	path         TEXT NOT NULL DEFAULT '',
	domain       TEXT NOT NULL DEFAULT '',
	max_age      INTEGER NOT NULL DEFAULT 0,
	first_run_id INTEGER NOT NULL DEFAULT 0,
	PRIMARY KEY (url, name, path, domain)
);

CREATE TABLE IF NOT EXISTS auth_headers (
	name         TEXT NOT NULL,
	bundle_url   TEXT NOT NULL,
	hostname     TEXT NOT NULL DEFAULT '',
	first_run_id INTEGER NOT NULL DEFAULT 0,
	PRIMARY KEY (name, bundle_url)
);

CREATE TABLE IF NOT EXISTS sinks (
	bundle_url   TEXT NOT NULL,
	name         TEXT NOT NULL,
	receiver     TEXT NOT NULL DEFAULT '',
	preview      TEXT NOT NULL DEFAULT '',
	offset       INTEGER NOT NULL DEFAULT 0,
	hostname     TEXT NOT NULL DEFAULT '',
	first_run_id INTEGER NOT NULL DEFAULT 0,
	PRIMARY KEY (bundle_url, name, offset)
);

CREATE TABLE IF NOT EXISTS cats (
	url          TEXT NOT NULL,
	name         TEXT NOT NULL,
	count        INTEGER NOT NULL DEFAULT 0,
	hostname     TEXT NOT NULL DEFAULT '',
	first_run_id INTEGER NOT NULL DEFAULT 0,
	PRIMARY KEY (url, name)
);

CREATE TABLE IF NOT EXISTS enum_paths (
	hostname        TEXT NOT NULL,
	path            TEXT NOT NULL,
	url             TEXT NOT NULL,
	kind            TEXT NOT NULL DEFAULT '',
	status_code     INTEGER NOT NULL DEFAULT 0,
	content_type    TEXT NOT NULL DEFAULT '',
	body_bytes      INTEGER NOT NULL DEFAULT 0,
	redirect_to     TEXT NOT NULL DEFAULT '',
	baseline_status INTEGER NOT NULL DEFAULT 0,
	first_run_id    INTEGER NOT NULL DEFAULT 0,
	PRIMARY KEY (hostname, path)
);

CREATE INDEX IF NOT EXISTS idx_specs_hostname ON specs (hostname);
CREATE INDEX IF NOT EXISTS idx_params_hostname ON params (hostname);
CREATE INDEX IF NOT EXISTS idx_host_tags_hostname ON host_tags (hostname);
CREATE INDEX IF NOT EXISTS idx_page_headers_hostname ON page_headers (hostname);
CREATE INDEX IF NOT EXISTS idx_page_cookies_hostname ON page_cookies (hostname);
CREATE INDEX IF NOT EXISTS idx_id_shapes_hostname ON id_shapes (hostname);
CREATE INDEX IF NOT EXISTS idx_sinks_hostname ON sinks (hostname);
CREATE INDEX IF NOT EXISTS idx_cats_hostname ON cats (hostname);
`

// migrate applies the schema idempotently. A database written by a newer
// schema fails loudly instead of half-working.
// provenanceStamps is the table/name pairs of the integer run-stamp
// columns: one list drives both the ensureColumn migration and the
// partial provenance indexes.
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

func migrate(ctx context.Context, db *sql.DB) error {
	if _, err := db.ExecContext(ctx, schemaSQL); err != nil {
		return fmt.Errorf("applying schema: %w", err)
	}
	// Columns added after the first schema release: CREATE TABLE IF
	// NOT EXISTS cannot add them to pre-existing databases.
	if err := ensureColumn(ctx, db, "ip_records", "hosting",
		`ALTER TABLE ip_records ADD COLUMN hosting TEXT NOT NULL DEFAULT ''`); err != nil {
		return err
	}
	if err := ensureColumn(ctx, db, "js_secrets", "confidence",
		`ALTER TABLE js_secrets ADD COLUMN confidence TEXT NOT NULL DEFAULT ''`); err != nil {
		return err
	}
	if err := ensureColumn(ctx, db, "js_bundles", "blob_hash",
		`ALTER TABLE js_bundles ADD COLUMN blob_hash TEXT NOT NULL DEFAULT ''`); err != nil {
		return err
	}
	if err := ensureColumn(ctx, db, "js_bundles", "size_bytes",
		`ALTER TABLE js_bundles ADD COLUMN size_bytes INTEGER NOT NULL DEFAULT 0`); err != nil {
		return err
	}
	if err := ensureColumn(ctx, db, "js_source_maps", "blob_hash",
		`ALTER TABLE js_source_maps ADD COLUMN blob_hash TEXT NOT NULL DEFAULT ''`); err != nil {
		return err
	}
	if err := ensureColumn(ctx, db, "js_source_maps", "size_bytes",
		`ALTER TABLE js_source_maps ADD COLUMN size_bytes INTEGER NOT NULL DEFAULT 0`); err != nil {
		return err
	}
	if err := ensureColumn(ctx, db, "runs", "done",
		`ALTER TABLE runs ADD COLUMN done INTEGER NOT NULL DEFAULT 0`); err != nil {
		return err
	}
	if err := ensureColumn(ctx, db, "runs", "total",
		`ALTER TABLE runs ADD COLUMN total INTEGER NOT NULL DEFAULT 0`); err != nil {
		return err
	}
	// Post-release columns: integer stamp columns and their provenance
	// indexes both derive from one list, so adding a pair cannot
	// produce an unstamped or unindexed column.
	for _, col := range provenanceStamps {
		alter := fmt.Sprintf(
			`ALTER TABLE %s ADD COLUMN %s INTEGER NOT NULL DEFAULT 0`,
			col.table, col.column)
		if err := ensureColumn(ctx, db, col.table, col.column, alter); err != nil {
			return err
		}
	}
	if err := ensureColumn(ctx, db, "pulse_results", "previous_classification",
		`ALTER TABLE pulse_results ADD COLUMN previous_classification TEXT NOT NULL DEFAULT ''`); err != nil {
		return err
	}
	if err := ensureColumn(ctx, db, "subdomains", "resolution",
		`ALTER TABLE subdomains ADD COLUMN resolution TEXT NOT NULL DEFAULT ''`); err != nil {
		return err
	}
	if err := ensureColumn(ctx, db, "pages", "denial_shape",
		`ALTER TABLE pages ADD COLUMN denial_shape TEXT NOT NULL DEFAULT ''`); err != nil {
		return err
	}
	if err := ensureColumn(ctx, db, "pages", "rendered",
		`ALTER TABLE pages ADD COLUMN rendered INTEGER NOT NULL DEFAULT 0`); err != nil {
		return err
	}
	if err := ensureColumn(ctx, db, "mail", "first_run_id",
		`ALTER TABLE mail ADD COLUMN first_run_id INTEGER NOT NULL DEFAULT 0`); err != nil {
		return err
	}
	if err := ensureColumn(ctx, db, "mail_records", "first_run_id",
		`ALTER TABLE mail_records ADD COLUMN first_run_id INTEGER NOT NULL DEFAULT 0`); err != nil {
		return err
	}
	if err := ensureColumn(ctx, db, "pulse_results", "denial_shape",
		`ALTER TABLE pulse_results ADD COLUMN denial_shape TEXT NOT NULL DEFAULT ''`); err != nil {
		return err
	}
	if err := ensureColumn(ctx, db, "log_events", "source",
		`ALTER TABLE log_events ADD COLUMN source TEXT NOT NULL DEFAULT 'server'`); err != nil {
		return err
	}
	if err := ensureColumn(ctx, db, "log_events", "phase",
		`ALTER TABLE log_events ADD COLUMN phase TEXT NOT NULL DEFAULT ''`); err != nil {
		return err
	}
	if err := ensureColumn(ctx, db, "log_events", "scope",
		`ALTER TABLE log_events ADD COLUMN scope TEXT NOT NULL DEFAULT ''`); err != nil {
		return err
	}
	if err := ensureColumn(ctx, db, "log_events", "refs",
		`ALTER TABLE log_events ADD COLUMN refs TEXT NOT NULL DEFAULT ''`); err != nil {
		return err
	}

	// Provenance-stamp indexes: they live here, not in the embedded
	// schema, because a v1 database gains the stamp columns only
	// through ensureColumn above - the index DDL would fail against
	// the un-migrated table.
	for _, idx := range provenanceStamps {
		ddl := fmt.Sprintf(
			`CREATE INDEX IF NOT EXISTS idx_%s_%s ON %s (%s) WHERE %s <> 0`,
			idx.table, idx.column, idx.table, idx.column, idx.column)
		if _, err := db.ExecContext(ctx, ddl); err != nil {
			return fmt.Errorf("creating provenance index: %w", err)
		}
	}

	var current int
	err := db.QueryRowContext(ctx, `SELECT version FROM schema_version`).Scan(&current)
	switch {
	case err == sql.ErrNoRows:
		if _, err := db.ExecContext(ctx, `INSERT INTO schema_version (version) VALUES (?)`,
			schemaVersion); err != nil {
			return fmt.Errorf("stamping schema version: %w", err)
		}
	case err != nil:
		return fmt.Errorf("reading schema version: %w", err)
	case current > schemaVersion:
		return fmt.Errorf("database schema version %d is newer than this build's %d",
			current, schemaVersion)
	case current < schemaVersion:
		if _, err := db.ExecContext(ctx,
			`UPDATE schema_version SET version = ?`, schemaVersion); err != nil {
			return fmt.Errorf("stamping schema version: %w", err)
		}
	}
	return nil
}

// ensureColumn runs the ALTER when the column is missing, silently
// skipping databases that already carry it.
func ensureColumn(ctx context.Context, db *sql.DB, table, column, alter string) error {
	rows, err := db.QueryContext(ctx, fmt.Sprintf(`PRAGMA table_info(%s)`, table))
	if err != nil {
		return fmt.Errorf("inspecting %s: %w", table, err)
	}
	defer rows.Close()
	for rows.Next() {
		var cid int
		var name, colType string
		var notNull int
		var defaultValue any
		var pk int
		if err := rows.Scan(&cid, &name, &colType, &notNull, &defaultValue, &pk); err != nil {
			return fmt.Errorf("scanning %s columns: %w", table, err)
		}
		if name == column {
			return nil
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("iterating %s columns: %w", table, err)
	}
	if _, err := db.ExecContext(ctx, alter); err != nil {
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
