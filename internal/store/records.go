package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// UpsertIPRecord writes one IP attribution row.
func (d *DB) UpsertIPRecord(ctx context.Context, record IPRecord, runID int64) error {
	_, err := d.db.ExecContext(ctx,
		`INSERT INTO ip_records (ip, ptr, asn, asn_name, prefix, country,
		                         proxied, asn_prefixes, reverse_sweep_names,
		                         queries_spent, internetdb_ports,
		                         internetdb_cpes, internetdb_tags, hosting,
		                         first_run_id, last_changed_run_id)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT (ip) DO UPDATE SET
		   ptr = excluded.ptr,
		   asn = excluded.asn,
		   asn_name = excluded.asn_name,
		   prefix = excluded.prefix,
		   country = excluded.country,
		   proxied = excluded.proxied,
		   asn_prefixes = excluded.asn_prefixes,
		   reverse_sweep_names = excluded.reverse_sweep_names,
		   queries_spent = excluded.queries_spent,
		   internetdb_ports = excluded.internetdb_ports,
		   internetdb_cpes = excluded.internetdb_cpes,
		   internetdb_tags = excluded.internetdb_tags,
		   hosting = excluded.hosting,
		   last_changed_run_id = CASE WHEN ip_records.ptr IS NOT excluded.ptr
		     OR ip_records.asn IS NOT excluded.asn
		     OR ip_records.asn_name IS NOT excluded.asn_name
		     OR ip_records.prefix IS NOT excluded.prefix
		     OR ip_records.country IS NOT excluded.country
		     OR ip_records.proxied IS NOT excluded.proxied
		     OR ip_records.asn_prefixes IS NOT excluded.asn_prefixes
		     OR ip_records.reverse_sweep_names IS NOT excluded.reverse_sweep_names
		     OR ip_records.internetdb_ports IS NOT excluded.internetdb_ports
		     OR ip_records.internetdb_cpes IS NOT excluded.internetdb_cpes
		     OR ip_records.internetdb_tags IS NOT excluded.internetdb_tags
		     OR ip_records.hosting IS NOT excluded.hosting
		     THEN excluded.last_changed_run_id
		     ELSE ip_records.last_changed_run_id END`,
		record.IP, record.PTR, record.ASN, record.ASNName, record.Prefix,
		record.Country, boolToInt(record.Proxied), joinPack(record.ASNPrefixes),
		joinPack(record.ReverseSweepNames), record.QueriesSpent,
		joinPack(record.InternetDBPorts), joinPack(record.InternetDBCPEs),
		joinPack(record.InternetDBTags), record.Hosting, runID, runID)
	return wrap("upsert ip record", err)
}

// IPRecord is one row of ip_records.
type IPRecord struct {
	IP                string
	PTR               string
	ASN               int
	ASNName           string
	Prefix            string
	Country           string
	Proxied           bool
	ASNPrefixes       []string
	ReverseSweepNames []string
	QueriesSpent      int
	InternetDBPorts   []string
	InternetDBCPEs    []string
	InternetDBTags    []string
	// Hosting is the operator-overlay label: the ASN org name matched
	// a [gate] hosting_asn_orgs substring. Label only, never a class.
	Hosting string
}

// escapeLike escapes the SQL LIKE wildcards so a query matches
// literally; callers wrap the result in % pairs.
func escapeLike(query string) string {
	replacer := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return replacer.Replace(query)
}

// ListIPRecords returns IP rows (query matches a substring of ip).
func (d *DB) ListIPRecords(ctx context.Context, query string, limit int) ([]IPRecord, error) {
	sqlQuery := `SELECT ip, ptr, asn, asn_name, prefix, country, proxied,
	                    asn_prefixes, reverse_sweep_names, queries_spent,
	                    internetdb_ports, internetdb_cpes, internetdb_tags,
	                    hosting
	             FROM ip_records`
	args := []any{}
	if query != "" {
		sqlQuery += ` WHERE ip LIKE ? ESCAPE '\'`
		args = append(args, "%"+escapeLike(query)+"%")
	}
	sqlQuery += ` ORDER BY ip LIMIT ?`
	args = append(args, limit)

	rows, err := d.db.QueryContext(ctx, sqlQuery, args...)
	if err != nil {
		return nil, wrap("list ip records", err)
	}
	defer rows.Close()

	var out []IPRecord
	for rows.Next() {
		var row IPRecord
		var prefixes, sweep, ports, cpes, tags string
		var proxied int
		if err := rows.Scan(&row.IP, &row.PTR, &row.ASN, &row.ASNName,
			&row.Prefix, &row.Country, &proxied, &prefixes, &sweep,
			&row.QueriesSpent, &ports, &cpes, &tags, &row.Hosting); err != nil {
			return nil, wrap("scan ip record", err)
		}
		row.Proxied = proxied == 1
		row.ASNPrefixes = splitPack(prefixes)
		row.ReverseSweepNames = splitPack(sweep)
		row.InternetDBPorts = splitPack(ports)
		row.InternetDBCPEs = splitPack(cpes)
		row.InternetDBTags = splitPack(tags)
		out = append(out, row)
	}
	return out, wrap("iterate ip records", rows.Err())
}

// CountIPRecords returns the IP row count.
func (d *DB) CountIPRecords(ctx context.Context) (int, error) {
	var count int
	if err := d.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM ip_records`).Scan(&count); err != nil {
		return 0, wrap("count ip records", err)
	}
	return count, nil
}

// UpsertPort records one nmap port row.
func (d *DB) UpsertPort(ctx context.Context, port Port, runID int64) error {
	_, err := d.db.ExecContext(ctx,
		`INSERT INTO ports (ip, port, proto, state, service, product, version, hostnames,
		                    first_run_id, last_changed_run_id)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT (ip, port, proto) DO UPDATE SET
		   state = excluded.state,
		   service = excluded.service,
		   product = excluded.product,
		   version = excluded.version,
		   hostnames = excluded.hostnames,
		   last_changed_run_id = CASE WHEN ports.state IS NOT excluded.state
		     OR ports.service IS NOT excluded.service
		     OR ports.product IS NOT excluded.product
		     OR ports.version IS NOT excluded.version
		     OR ports.hostnames IS NOT excluded.hostnames
		     THEN excluded.last_changed_run_id ELSE ports.last_changed_run_id END`,
		port.IP, port.Port, port.Proto, port.State, port.Service,
		port.Product, port.Version, joinPack(port.Hostnames), runID, runID)
	return wrap("upsert port", err)
}

// Port is one row of ports.
type Port struct {
	IP        string
	Port      int
	Proto     string
	State     string
	Service   string
	Product   string
	Version   string
	Hostnames []string
}

// ListPorts returns port rows (query matches an ip or service
// substring, per the view_target substring contract).
func (d *DB) ListPorts(ctx context.Context, query string, limit int) ([]Port, error) {
	sqlQuery := `SELECT ip, port, proto, state, service, product, version, hostnames
	          FROM ports`
	args := []any{}
	if query != "" {
		sqlQuery += ` WHERE ip LIKE ? ESCAPE '\' OR service LIKE ? ESCAPE '\'`
		args = append(args, "%"+escapeLike(query)+"%", "%"+escapeLike(query)+"%")
	}
	sqlQuery += ` ORDER BY ip, port LIMIT ?`
	args = append(args, limit)

	rows, err := d.db.QueryContext(ctx, sqlQuery, args...)
	if err != nil {
		return nil, wrap("list ports", err)
	}
	defer rows.Close()

	var out []Port
	for rows.Next() {
		var row Port
		var hostnames string
		if err := rows.Scan(&row.IP, &row.Port, &row.Proto, &row.State,
			&row.Service, &row.Product, &row.Version, &hostnames); err != nil {
			return nil, wrap("scan port", err)
		}
		row.Hostnames = splitPack(hostnames)
		out = append(out, row)
	}
	return out, wrap("iterate ports", rows.Err())
}

// UpsertTakeover writes one takeover candidacy row. runID stamps
// provenance: the inserting run owns first_run_id; a re-evaluation
// stamps last_changed_run_id only when viability or confirmed flips.
func (d *DB) UpsertTakeover(ctx context.Context, record Takeover, runID int64) error {
	_, err := d.db.ExecContext(ctx,
		`INSERT INTO takeover (hostname, cname_target, service, viability, confirmed,
		                       evidence, first_run_id)
		 VALUES (?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT (hostname) DO UPDATE SET
		   cname_target = excluded.cname_target,
		   service = excluded.service,
		   viability = excluded.viability,
		   confirmed = excluded.confirmed,
		   evidence = excluded.evidence,
		   last_changed_run_id = CASE WHEN takeover.viability <> excluded.viability
		                              OR takeover.confirmed <> excluded.confirmed
		                             THEN ? ELSE takeover.last_changed_run_id END`,
		record.Hostname, record.CNAMETarget, record.Service, record.Viability,
		boolToInt(record.Confirmed), record.Evidence, runID, runID)
	return wrap("upsert takeover", err)
}

// Takeover is one row of takeover.
type Takeover struct {
	Hostname    string
	CNAMETarget string
	Service     string
	Viability   string
	Confirmed   bool
	Evidence    string
}

// ListTakeover returns takeover rows, confirmed first.
func (d *DB) ListTakeover(ctx context.Context, limit int) ([]Takeover, error) {
	rows, err := d.db.QueryContext(ctx,
		`SELECT hostname, cname_target, service, viability, confirmed, evidence
		 FROM takeover ORDER BY confirmed DESC, hostname LIMIT ?`, limit)
	if err != nil {
		return nil, wrap("list takeover", err)
	}
	defer rows.Close()

	var out []Takeover
	for rows.Next() {
		var row Takeover
		var confirmed int
		if err := rows.Scan(&row.Hostname, &row.CNAMETarget, &row.Service,
			&row.Viability, &confirmed, &row.Evidence); err != nil {
			return nil, wrap("scan takeover", err)
		}
		row.Confirmed = confirmed == 1
		out = append(out, row)
	}
	return out, wrap("iterate takeover", rows.Err())
}

type mailFindingKey struct {
	severity string
	detail   string
	protocol string
}

// ReplaceMailFindings replaces the current mail posture findings with
// one run's findings in a single transaction, so repeated runs never
// accumulate duplicate rows. Surviving findings keep their original
// first_run_id for provenance.
func (d *DB) ReplaceMailFindings(ctx context.Context, findings []MailFinding, runID int64) error {
	tx, err := d.db.BeginTx(ctx, nil)
	if err != nil {
		return wrap("begin mail findings", err)
	}
	defer func() { _ = tx.Rollback() }()
	existing := map[mailFindingKey]int64{}
	rows, err := tx.QueryContext(ctx,
		`SELECT severity, detail, protocol, first_run_id FROM mail`)
	if err != nil {
		return wrap("read mail findings", err)
	}
	for rows.Next() {
		var key mailFindingKey
		var first int64
		if err := rows.Scan(&key.severity, &key.detail, &key.protocol, &first); err != nil {
			_ = rows.Close()
			return wrap("scan mail finding", err)
		}
		existing[key] = first
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return wrap("iterate mail findings", err)
	}
	if err := rows.Close(); err != nil {
		return wrap("close mail findings", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM mail`); err != nil {
		return wrap("clear mail findings", err)
	}
	seen := map[mailFindingKey]bool{}
	for _, finding := range findings {
		key := mailFindingKey{
			severity: finding.Severity, detail: finding.Detail, protocol: finding.Protocol,
		}
		if seen[key] {
			continue
		}
		seen[key] = true
		first := runID
		if prior, ok := existing[key]; ok {
			first = prior
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO mail (severity, detail, protocol, first_run_id) VALUES (?, ?, ?, ?)`,
			finding.Severity, finding.Detail, finding.Protocol, first); err != nil {
			return wrap("insert mail finding", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return wrap("commit mail findings", err)
	}
	return nil
}

// SetMailRecord records one per-protocol structured value.
func (d *DB) SetMailRecord(ctx context.Context, protocol, key, value string) error {
	_, err := d.db.ExecContext(ctx,
		`INSERT INTO mail_records (protocol, detail_key, detail_value)
		 VALUES (?, ?, ?)
		 ON CONFLICT (protocol, detail_key, detail_value) DO NOTHING`,
		protocol, key, value)
	return wrap("set mail record", err)
}

type mailRecordKey struct {
	protocol string
	key      string
	value    string
}

// ReplaceMailRecords replaces the per-protocol structured record set in
// one transaction. Mail records describe the current protocol posture:
// a clean collection replaces the stored set wholesale so stale rows
// (including absence evidence recorded during a resolver outage) are
// evicted. Surviving rows keep their original first_run_id. RDAP rows
// are not part of this set and are upserted separately; MX provider
// rows are part of the replacement set.
func (d *DB) ReplaceMailRecords(ctx context.Context, records []MailRecord, runID int64) error {
	tx, err := d.db.BeginTx(ctx, nil)
	if err != nil {
		return wrap("begin mail records", err)
	}
	defer func() { _ = tx.Rollback() }()
	existing := map[mailRecordKey]int64{}
	rows, err := tx.QueryContext(ctx,
		`SELECT protocol, detail_key, detail_value, first_run_id
		 FROM mail_records WHERE protocol <> 'rdap'`)
	if err != nil {
		return wrap("read mail records", err)
	}
	for rows.Next() {
		var key mailRecordKey
		var first int64
		if err := rows.Scan(&key.protocol, &key.key, &key.value, &first); err != nil {
			_ = rows.Close()
			return wrap("scan mail record", err)
		}
		existing[key] = first
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return wrap("iterate mail records", err)
	}
	if err := rows.Close(); err != nil {
		return wrap("close mail records", err)
	}
	if _, err := tx.ExecContext(ctx,
		`DELETE FROM mail_records WHERE protocol <> 'rdap'`); err != nil {
		return wrap("clear mail records", err)
	}
	seen := map[mailRecordKey]bool{}
	for _, record := range records {
		key := mailRecordKey{
			protocol: record.Protocol, key: record.Key, value: record.Value,
		}
		if seen[key] {
			continue
		}
		seen[key] = true
		first := runID
		if prior, ok := existing[key]; ok {
			first = prior
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO mail_records (protocol, detail_key, detail_value, first_run_id)
			 VALUES (?, ?, ?, ?)
			 ON CONFLICT (protocol, detail_key, detail_value) DO NOTHING`,
			record.Protocol, record.Key, record.Value, first); err != nil {
			return wrap("insert mail record", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return wrap("commit mail records", err)
	}
	return nil
}

// MailFinding is one row of mail.
type MailFinding struct {
	ID         int64
	Severity   string
	Detail     string
	Protocol   string
	FirstRunID int64
}

// ListMailFindings returns mail findings.
func (d *DB) ListMailFindings(ctx context.Context, limit int) ([]MailFinding, error) {
	rows, err := d.db.QueryContext(ctx,
		`SELECT finding_id, severity, detail, protocol, first_run_id FROM mail
		 ORDER BY finding_id LIMIT ?`, limit)
	if err != nil {
		return nil, wrap("list mail findings", err)
	}
	defer rows.Close()

	var out []MailFinding
	for rows.Next() {
		var row MailFinding
		if err := rows.Scan(&row.ID, &row.Severity, &row.Detail, &row.Protocol, &row.FirstRunID); err != nil {
			return nil, wrap("scan mail finding", err)
		}
		out = append(out, row)
	}
	return out, wrap("iterate mail findings", rows.Err())
}

// MailRecord is one row of mail_records.
type MailRecord struct {
	Protocol   string
	Key        string
	Value      string
	FirstRunID int64
}

// ListMailRecords returns the structured per-protocol values (query
// matches a protocol or value substring, per the view_target substring
// contract).
func (d *DB) ListMailRecords(ctx context.Context, query string, limit int) ([]MailRecord, error) {
	sqlQuery := `SELECT protocol, detail_key, detail_value, first_run_id FROM mail_records`
	args := []any{}
	if query != "" {
		sqlQuery += ` WHERE protocol LIKE ? ESCAPE '\' OR detail_value LIKE ? ESCAPE '\'`
		args = append(args, "%"+escapeLike(query)+"%", "%"+escapeLike(query)+"%")
	}
	sqlQuery += ` ORDER BY protocol, detail_key LIMIT ?`
	args = append(args, limit)

	rows, err := d.db.QueryContext(ctx, sqlQuery, args...)
	if err != nil {
		return nil, wrap("list mail records", err)
	}
	defer rows.Close()

	var out []MailRecord
	for rows.Next() {
		var row MailRecord
		if err := rows.Scan(&row.Protocol, &row.Key, &row.Value, &row.FirstRunID); err != nil {
			return nil, wrap("scan mail record", err)
		}
		out = append(out, row)
	}
	return out, wrap("iterate mail records", rows.Err())
}

// UpsertCVE writes one CVE result row.
func (d *DB) UpsertCVE(ctx context.Context, cve CVE, runID int64) error {
	_, err := d.db.ExecContext(ctx,
		`INSERT INTO cves (cve_id, sources, published, cvss, kev, epss,
		                   npms_score, description, matched_packages,
		                   first_run_id, last_changed_run_id)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT (cve_id) DO UPDATE SET
		   sources = excluded.sources,
		   published = excluded.published,
		   cvss = excluded.cvss,
		   kev = excluded.kev,
		   epss = excluded.epss,
		   npms_score = excluded.npms_score,
		   description = excluded.description,
		   matched_packages = excluded.matched_packages,
		   last_changed_run_id = CASE WHEN cves.sources IS NOT excluded.sources
		     OR cves.published IS NOT excluded.published
		     OR cves.cvss IS NOT excluded.cvss
		     OR cves.kev IS NOT excluded.kev
		     OR cves.epss IS NOT excluded.epss
		     OR cves.npms_score IS NOT excluded.npms_score
		     OR cves.description IS NOT excluded.description
		     OR cves.matched_packages IS NOT excluded.matched_packages
		     THEN excluded.last_changed_run_id ELSE cves.last_changed_run_id END`,
		cve.ID, joinPack(cve.Sources), cve.Published, cve.CVSS,
		boolToInt(cve.KEV), cve.EPSS, cve.NPMSScore, cve.Description,
		joinPack(cve.MatchedPackages), runID, runID)
	return wrap("upsert cve", err)
}

// CVE is one row of cves.
type CVE struct {
	ID              string
	Sources         []string
	Published       string
	CVSS            float64
	KEV             bool
	EPSS            float64
	NPMSScore       float64
	Description     string
	MatchedPackages []string
}

// ListCVEs returns CVE rows, KEV first, then EPSS, then CVSS.
func (d *DB) ListCVEs(ctx context.Context, limit int) ([]CVE, error) {
	rows, err := d.db.QueryContext(ctx,
		`SELECT cve_id, sources, published, cvss, kev, epss, npms_score,
		        description, matched_packages
		 FROM cves
		 ORDER BY kev DESC, epss DESC, cvss DESC, cve_id LIMIT ?`, limit)
	if err != nil {
		return nil, wrap("list cves", err)
	}
	defer rows.Close()

	var out []CVE
	for rows.Next() {
		var row CVE
		var sources, matched string
		var kev int
		if err := rows.Scan(&row.ID, &sources, &row.Published, &row.CVSS,
			&kev, &row.EPSS, &row.NPMSScore, &row.Description, &matched); err != nil {
			return nil, wrap("scan cve", err)
		}
		row.Sources = splitPack(sources)
		row.MatchedPackages = splitPack(matched)
		row.KEV = kev == 1
		out = append(out, row)
	}
	return out, wrap("iterate cves", rows.Err())
}

// GetCVEMemo reads one memo entry; a missing or expired entry returns
// sql.ErrNoRows. Entries older than the TTL are treated as a miss so
// advisories published after the first lookup still surface on a later
// pass.
func (d *DB) GetCVEMemo(ctx context.Context, product, queryKey string, ttl time.Duration) (string, error) {
	var result string
	cutoff := time.Now().UTC().Add(-ttl).Format(time.RFC3339)
	err := d.db.QueryRowContext(ctx,
		`SELECT result_json FROM cve_memo
		 WHERE product = ? AND query_key = ? AND fetched_at > ?`,
		product, queryKey, cutoff).Scan(&result)
	if errors.Is(err, sql.ErrNoRows) {
		return "", err
	}
	if err != nil {
		return "", wrap("get cve memo", err)
	}
	return result, nil
}

// PutCVEMemo writes one memo entry.
func (d *DB) PutCVEMemo(ctx context.Context, product, queryKey, resultJSON string, fetchedAt time.Time) error {
	_, err := d.db.ExecContext(ctx,
		`INSERT INTO cve_memo (product, query_key, result_json, fetched_at)
		 VALUES (?, ?, ?, ?)
		 ON CONFLICT (product, query_key) DO UPDATE SET
		   result_json = excluded.result_json,
		   fetched_at = excluded.fetched_at`,
		product, queryKey, resultJSON, fetchedAt.UTC().Format(time.RFC3339))
	return wrap("put cve memo", err)
}

// AddLogEvent appends one run log event through the shared log writer.
func (d *DB) AddLogEvent(ctx context.Context, runID int64, ts time.Time,
	stage, level, host, event, detail string,
) error {
	scopeVerdict := LogScopePassive
	if d.domain != "" {
		verdict, err := d.LogScopeForTarget(ctx, d.domain, host)
		if err != nil {
			return err
		}
		scopeVerdict = verdict
	}
	_, err := d.AppendLogEvent(ctx, LogAppend{
		Source: LogSourceServer, RunID: runID, TS: ts, Phase: LogPhaseScout,
		Stage: stage, Level: level, Target: host, Event: event, Observed: detail,
		Scope: scopeVerdict,
	})
	return err
}

// Log source values stored in log_events.source.
const (
	LogSourceAll    = "all"
	LogSourceServer = "server"
	LogSourceAgent  = "agent"
)

// Log phase values: server rows use scout, agent rows use the research phases.
const (
	LogPhaseScout        = "scout"
	LogPhaseDueDiligence = "due-diligence"
	LogPhaseCapture      = "capture"
	LogPhaseTest         = "test"
	LogPhaseReport       = "report"
)

// Scope verdicts derived for agent log entries.
const (
	LogScopeInScope    = "in-scope"
	LogScopeOutOfScope = "out-of-scope"
	LogScopePassive    = "passive"
)

// LogRef is one typed reference attached to an agent log entry.
type LogRef struct {
	Kind  string `json:"kind"`
	Value string `json:"value"`
}

// AgentLogAppend is one agent-authored log entry to append.
type AgentLogAppend struct {
	Phase    string
	Target   string
	Event    string
	Observed string
	Scope    string
	Refs     []LogRef
}

// AddAgentLogEvent appends one agent-sourced log entry through the
// shared log writer and returns the assigned event id.
func (d *DB) AddAgentLogEvent(ctx context.Context, ts time.Time, entry AgentLogAppend) (int64, error) {
	return d.AppendLogEvent(ctx, LogAppend{
		Source: LogSourceAgent, TS: ts, Phase: entry.Phase, Target: entry.Target,
		Event: entry.Event, Observed: entry.Observed, Scope: entry.Scope, Refs: entry.Refs,
	})
}

func encodeLogRefs(refs []LogRef) (string, error) {
	if len(refs) == 0 {
		return "[]", nil
	}
	encoded, err := json.Marshal(refs)
	if err != nil {
		return "", err
	}
	return string(encoded), nil
}

func decodeLogRefs(raw string) ([]LogRef, error) {
	refs := []LogRef{}
	if raw == "" {
		return refs, nil
	}
	if err := json.Unmarshal([]byte(raw), &refs); err != nil {
		return nil, err
	}
	if refs == nil {
		refs = []LogRef{}
	}
	return refs, nil
}

// LogEvent is one row of log_events.
type LogEvent struct {
	ID     int64    `json:"id"`
	TS     string   `json:"ts"`
	Source string   `json:"source"`
	RunID  int64    `json:"run_id"`
	Phase  string   `json:"phase"`
	Host   string   `json:"target"`
	Event  string   `json:"event"`
	Detail string   `json:"observed"`
	Scope  string   `json:"scope"`
	Refs   []LogRef `json:"refs"`
}

// LogFilter selects recent-first log rows for the target log.
type LogFilter struct {
	Source      string
	ServerRunID *int64
	Phase       string
	Scope       string
	Target      string
	Query       string
	Since       time.Time
	Until       time.Time
	Cursor      int64
	Limit       int
}

// ListLogEvents returns one recent-first page of log rows. hasMore is
// true when another page exists below the returned rows.
func (d *DB) ListLogEvents(ctx context.Context, filter LogFilter) ([]LogEvent, bool, error) {
	if filter.Limit <= 0 {
		return nil, false, fmt.Errorf("log list limit must be positive, got %d", filter.Limit)
	}
	query := `SELECT event_id, ts, source, run_id, phase,
	                 host, event, detail, scope, refs
	          FROM log_events WHERE 1 = 1`
	args := []any{}
	if filter.Source != "" && filter.Source != LogSourceAll {
		query += ` AND source = ?`
		args = append(args, filter.Source)
	}
	if filter.ServerRunID != nil {
		query += ` AND (source = ? OR run_id = ?)`
		args = append(args, LogSourceAgent, *filter.ServerRunID)
	}
	if filter.Phase != "" {
		query += ` AND phase = ?`
		args = append(args, filter.Phase)
	}
	if filter.Scope != "" {
		query += ` AND scope = ?`
		args = append(args, filter.Scope)
	}
	if filter.Target != "" {
		query += ` AND host = ?`
		args = append(args, filter.Target)
	}
	if filter.Query != "" {
		escaped := "%" + escapeLike(filter.Query) + "%"
		query += ` AND (host LIKE ? ESCAPE '\' OR event LIKE ? ESCAPE '\'` +
			` OR detail LIKE ? ESCAPE '\' OR refs LIKE ? ESCAPE '\'` +
			` OR phase LIKE ? ESCAPE '\' OR scope LIKE ? ESCAPE '\'` +
			` OR source LIKE ? ESCAPE '\' OR ts LIKE ? ESCAPE '\'` +
			` OR CAST(run_id AS TEXT) LIKE ? ESCAPE '\'` +
			` OR CAST(event_id AS TEXT) LIKE ? ESCAPE '\')`
		for i := 0; i < 10; i++ {
			args = append(args, escaped)
		}
	}
	if !filter.Since.IsZero() {
		query += ` AND julianday(ts) >= julianday(?)`
		args = append(args, filter.Since.UTC().Format(time.RFC3339Nano))
	}
	if !filter.Until.IsZero() {
		query += ` AND julianday(ts) <= julianday(?)`
		args = append(args, filter.Until.UTC().Format(time.RFC3339Nano))
	}
	if filter.Cursor > 0 {
		query += ` AND event_id < ?`
		args = append(args, filter.Cursor)
	}
	query += ` ORDER BY event_id DESC LIMIT ?`
	args = append(args, filter.Limit+1)

	rows, err := d.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, false, wrap("list log events", err)
	}
	defer rows.Close()

	out := make([]LogEvent, 0)
	for rows.Next() {
		var row LogEvent
		var refs string
		if err := rows.Scan(&row.ID, &row.TS, &row.Source, &row.RunID,
			&row.Phase, &row.Host, &row.Event, &row.Detail, &row.Scope, &refs); err != nil {
			return nil, false, wrap("scan log event", err)
		}
		row.Refs, err = decodeLogRefs(refs)
		if err != nil {
			return nil, false, wrap("decode log refs", err)
		}
		out = append(out, row)
	}
	if err := rows.Err(); err != nil {
		return nil, false, wrap("list log events", err)
	}
	hasMore := len(out) > filter.Limit
	if hasMore {
		out = out[:filter.Limit]
	}
	return out, hasMore, nil
}

// trimRunsPerRunTables are the per-run tables TrimRuns cascades with
// the run deletions. The names are schema constants, not user input;
// the identifier is a fixed set, so the string-built statement is not
// injectable (nolint: gosec).
var trimRunsPerRunTables = []string{"catch_all", "source_health", "crawl_health"}

// TrimRuns removes run rows beyond keepRuns, keeping the newest, and
// deletes the per-run tables that only ever read the latest run
// (catch_all, source_health, crawl_health): without the cascade those
// three accumulate one run's worth of rows forever. The target log is
// never trimmed.
func (d *DB) TrimRuns(ctx context.Context, keepRuns int) error {
	tx, err := d.db.BeginTx(ctx, nil)
	if err != nil {
		return wrap("trim runs", err)
	}
	defer tx.Rollback()

	for _, table := range trimRunsPerRunTables {
		//nolint:gosec // table names are a fixed schema constant list.
		if _, err := tx.ExecContext(ctx,
			`DELETE FROM `+table+` WHERE run_id NOT IN (
			   SELECT run_id FROM runs ORDER BY run_id DESC LIMIT ?
			 )`, keepRuns); err != nil {
			return wrap("trim runs", err)
		}
	}
	if _, err := tx.ExecContext(ctx,
		`DELETE FROM runs WHERE run_id NOT IN (
		   SELECT run_id FROM runs ORDER BY run_id DESC LIMIT ?
		 )`, keepRuns); err != nil {
		return wrap("trim runs", err)
	}
	return wrap("trim runs", tx.Commit())
}
