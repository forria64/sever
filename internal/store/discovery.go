package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

func wrap(what string, err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%s: %w", what, err)
}

// UpsertSubdomain merges one discovered hostname into subdomains.
// Sources accumulate across calls; callers then set gate fields and
// resolved IPs separately. runID stamps first_run_id on the inserting
// run only; re-seen hostnames keep their origin run.
func (d *DB) UpsertSubdomain(ctx context.Context, hostname string, sources []string,
	firstSeen time.Time, runID int64) error {
	tx, err := d.db.BeginTx(ctx, nil)
	if err != nil {
		return wrap("upsert subdomain", err)
	}
	defer tx.Rollback()

	var existing string
	err = tx.QueryRowContext(ctx,
		`SELECT sources FROM subdomains WHERE hostname = ?`, hostname).
		Scan(&existing)
	switch {
	case err == nil:
		merged := dedupeJoin(existing, joinPack(sources))
		if _, err := tx.ExecContext(ctx,
			`UPDATE subdomains SET sources = ? WHERE hostname = ?`,
			merged, hostname); err != nil {
			return wrap("upsert subdomain", err)
		}
	case isNoRows(err):
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO subdomains (hostname, sources, ips, first_seen, first_run_id)
			 VALUES (?, ?, '', ?, ?)`,
			hostname, joinPack(sources), firstSeen.UTC().Format(time.RFC3339),
			runID); err != nil {
			return wrap("upsert subdomain", err)
		}
	default:
		return wrap("upsert subdomain", err)
	}
	return wrap("upsert subdomain", tx.Commit())
}

// SetSubdomainGate writes the gate class and deciding signal.
func (d *DB) SetSubdomainGate(ctx context.Context, hostname, class, signal string) error {
	_, err := d.db.ExecContext(ctx,
		`UPDATE subdomains SET gate_class = ?, gate_signal = ? WHERE hostname = ?`,
		class, signal, hostname)
	return wrap("set subdomain gate", err)
}

// SetSubdomainIPs backfills resolved addresses for a hostname. runID
// stamps live_run_id on the first non-empty resolution; the stamp never
// moves, so "newly live" reports once per hostname.
func (d *DB) SetSubdomainIPs(ctx context.Context, hostname string, ips []string,
	runID int64) error {
	packed := joinPack(ips)
	tx, err := d.db.BeginTx(ctx, nil)
	if err != nil {
		return wrap("set subdomain ips", err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx,
		`UPDATE subdomains SET ips = ?,
		   live_run_id = CASE WHEN live_run_id = 0 AND ? <> ''
		                      THEN ? ELSE live_run_id END
		 WHERE hostname = ?`,
		packed, packed, runID, hostname); err != nil {
		return wrap("set subdomain ips", err)
	}
	existing := map[string]bool{}
	rows, err := tx.QueryContext(ctx, `SELECT ip FROM host_ips WHERE hostname = ?`, hostname)
	if err != nil {
		return wrap("read host ips", err)
	}
	for rows.Next() {
		var ip string
		if err := rows.Scan(&ip); err != nil {
			_ = rows.Close()
			return wrap("scan host ips", err)
		}
		existing[ip] = true
	}
	if err := rows.Close(); err != nil {
		return wrap("close host ips", err)
	}
	if err := rows.Err(); err != nil {
		return wrap("iterate host ips", err)
	}
	wanted := map[string]bool{}
	for _, ip := range ips {
		if ip == "" || wanted[ip] {
			continue
		}
		wanted[ip] = true
		if existing[ip] {
			continue
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO host_ips (hostname, ip, first_run_id, last_changed_run_id)
			 VALUES (?, ?, ?, ?)`, hostname, ip, runID, runID); err != nil {
			return wrap("insert host ip", err)
		}
	}
	for ip := range existing {
		if wanted[ip] {
			continue
		}
		if _, err := tx.ExecContext(ctx,
			`DELETE FROM host_ips WHERE hostname = ? AND ip = ?`, hostname, ip); err != nil {
			return wrap("delete host ip", err)
		}
	}
	return wrap("set subdomain ips", tx.Commit())
}

// MarkSubdomainDormant appends the dormant marker to a hostname's gate
// signal: a crawl fetch met typed DNS absence, so the host is dead, not
// broken. Idempotent; never touches the gate class.
func (d *DB) MarkSubdomainDormant(ctx context.Context, hostname string) error {
	_, err := d.db.ExecContext(ctx,
		`UPDATE subdomains
		 SET gate_signal = CASE
		   WHEN TRIM(gate_signal) = '' THEN ?
		   ELSE TRIM(gate_signal) || ' ' || ?
		 END
		 WHERE hostname = ? AND gate_signal NOT LIKE ?`,
		dormantMarker, dormantMarker, hostname, "%"+dormantMarker+"%")
	return wrap("mark subdomain dormant", err)
}

// dormantMarker is appended to gate_signal when DNS absence was
// observed at crawl time.
const dormantMarker = "; dormant"

// DormantHostnames lists hostnames carrying the dormant marker.
func (d *DB) DormantHostnames(ctx context.Context, limit int) (map[string]bool, error) {
	rows, err := d.db.QueryContext(ctx,
		`SELECT hostname FROM subdomains WHERE gate_signal LIKE ? LIMIT ?`,
		"%"+dormantMarker+"%", limit)
	if err != nil {
		return nil, wrap("list dormant hostnames", err)
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var hostname string
		if err := rows.Scan(&hostname); err != nil {
			return nil, wrap("scan dormant hostname", err)
		}
		out[hostname] = true
	}
	return out, wrap("iterate dormant hostnames", rows.Err())
}

// Subdomain is one row of subdomains.
type Subdomain struct {
	Hostname   string
	Sources    []string
	IPs        []string
	GateClass  string
	GateSignal string
	FirstSeen  string
	Resolution string
}

// SetSubdomainResolution records the last DNS resolution status for a host.
func (d *DB) SetSubdomainResolution(ctx context.Context, hostname, resolution string) error {
	_, err := d.db.ExecContext(ctx,
		`UPDATE subdomains SET resolution = ? WHERE hostname = ?`, resolution, hostname)
	return wrap("set subdomain resolution", err)
}

// ListSubdomains returns rows in hostname order (query matches a
// hostname or gate-class substring, per the view_target substring
// contract).
func (d *DB) ListSubdomains(ctx context.Context, query string, limit int) ([]Subdomain, error) {
	sqlQuery := `SELECT hostname, sources, ips, gate_class, gate_signal, first_seen, resolution
	          FROM subdomains`
	args := []any{}
	if query != "" {
		sqlQuery += ` WHERE hostname LIKE ? ESCAPE '\' OR gate_class LIKE ? ESCAPE '\'`
		args = append(args, "%"+escapeLike(query)+"%", "%"+escapeLike(query)+"%")
	}
	sqlQuery += ` ORDER BY hostname LIMIT ?`
	args = append(args, limit)

	rows, err := d.db.QueryContext(ctx, sqlQuery, args...)
	if err != nil {
		return nil, wrap("list subdomains", err)
	}
	defer rows.Close()

	var out []Subdomain
	for rows.Next() {
		var row Subdomain
		var sources, ips string
		if err := rows.Scan(&row.Hostname, &sources, &ips,
			&row.GateClass, &row.GateSignal, &row.FirstSeen, &row.Resolution); err != nil {
			return nil, wrap("scan subdomain", err)
		}
		row.Sources = splitPack(sources)
		row.IPs = splitPack(ips)
		out = append(out, row)
	}
	return out, wrap("iterate subdomains", rows.Err())
}

// CountSubdomains returns the row count, optionally filtered.
func (d *DB) CountSubdomains(ctx context.Context, gateClass string) (int, error) {
	query := `SELECT COUNT(*) FROM subdomains`
	args := []any{}
	if gateClass != "" {
		query += ` WHERE gate_class = ?`
		args = append(args, gateClass)
	}
	var count int
	if err := d.db.QueryRowContext(ctx, query, args...).Scan(&count); err != nil {
		return 0, wrap("count subdomains", err)
	}
	return count, nil
}

// UnresolvedHostnames lists hostnames whose ips column is empty, for
// the attribution stage's resolve pass. limit <= 0 returns all rows.
func (d *DB) UnresolvedHostnames(ctx context.Context, limit int) ([]string, error) {
	query := `SELECT hostname FROM subdomains WHERE ips = ''
		 ORDER BY CASE WHEN sources LIKE '%scope-seed%' THEN 0 ELSE 1 END, hostname`
	args := []any{}
	if limit > 0 {
		query += ` LIMIT ?`
		args = append(args, limit)
	}
	rows, err := d.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, wrap("unresolved hostnames", err)
	}
	defer rows.Close()

	var hostnames []string
	for rows.Next() {
		var hostname string
		if err := rows.Scan(&hostname); err != nil {
			return nil, wrap("scan hostname", err)
		}
		hostnames = append(hostnames, hostname)
	}
	return hostnames, wrap("iterate hostnames", rows.Err())
}

// CountUnresolvedHostnames counts hostnames whose ips column is empty.
func (d *DB) CountUnresolvedHostnames(ctx context.Context) (int, error) {
	var count int
	if err := d.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM subdomains WHERE ips = ''`).Scan(&count); err != nil {
		return 0, wrap("count unresolved hostnames", err)
	}
	return count, nil
}

// UpsertURL merges one URL with its sources.
func (d *DB) UpsertURL(ctx context.Context, url string, sources []string, runID int64) error {
	host := urlHost(url)
	tx, err := d.db.BeginTx(ctx, nil)
	if err != nil {
		return wrap("upsert url", err)
	}
	defer tx.Rollback()

	var existing string
	err = tx.QueryRowContext(ctx,
		`SELECT sources FROM urls WHERE url = ?`, url).Scan(&existing)
	switch {
	case err == nil:
		merged := dedupeJoin(existing, joinPack(sources))
		if _, err := tx.ExecContext(ctx,
			`UPDATE urls SET sources = ?, hostname = ?,
			   last_changed_run_id = CASE WHEN urls.sources <> ? THEN ?
			                            ELSE urls.last_changed_run_id END
			 WHERE url = ?`, merged, host, merged, runID, url); err != nil {
			return wrap("upsert url", err)
		}
	case isNoRows(err):
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO urls (url, sources, hostname, first_run_id, last_changed_run_id)
			 VALUES (?, ?, ?, ?, ?)`,
			url, joinPack(sources), host, runID, runID); err != nil {
			return wrap("upsert url", err)
		}
	default:
		return wrap("upsert url", err)
	}
	return wrap("upsert url", tx.Commit())
}

// ListURLs returns rows in url order.
func (d *DB) ListURLs(ctx context.Context, limit int) ([]URL, error) {
	rows, err := d.db.QueryContext(ctx,
		`SELECT url, sources FROM urls ORDER BY url LIMIT ?`, limit)
	if err != nil {
		return nil, wrap("list urls", err)
	}
	defer rows.Close()

	var out []URL
	for rows.Next() {
		var row URL
		var sources string
		if err := rows.Scan(&row.URL, &sources); err != nil {
			return nil, wrap("scan url", err)
		}
		row.Sources = splitPack(sources)
		out = append(out, row)
	}
	return out, wrap("iterate urls", rows.Err())
}

// URL is one row of urls.
type URL struct {
	URL     string
	Sources []string
}

// CountURLs returns the row count.
func (d *DB) CountURLs(ctx context.Context) (int, error) {
	var count int
	if err := d.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM urls`).Scan(&count); err != nil {
		return 0, wrap("count urls", err)
	}
	return count, nil
}

// UpsertDNS merges one DNS record.
func (d *DB) UpsertDNS(ctx context.Context, owner, rtype, value string, ttl int, runID int64) error {
	_, err := d.db.ExecContext(ctx,
		`INSERT INTO dns (owner, rtype, value, ttl, first_run_id, last_changed_run_id)
		 VALUES (?, ?, ?, ?, ?, ?)
		 ON CONFLICT (owner, rtype, value) DO UPDATE SET
		   ttl = excluded.ttl,
		   last_changed_run_id = CASE WHEN dns.ttl IS NOT excluded.ttl
		     THEN excluded.last_changed_run_id ELSE dns.last_changed_run_id END`,
		owner, rtype, value, ttl, runID, runID)
	return wrap("upsert dns", err)
}

// DNSRecord is one row of dns.
type DNSRecord struct {
	Owner string
	RType string
	Value string
	TTL   int
}

// ListDNS returns dns rows filtered by record type (empty means all).
func (d *DB) ListDNS(ctx context.Context, rtype string, limit int) ([]DNSRecord, error) {
	query := `SELECT owner, rtype, value, ttl FROM dns`
	args := []any{}
	if rtype != "" {
		query += ` WHERE rtype = ?`
		args = append(args, rtype)
	}
	query += ` ORDER BY owner, rtype, value LIMIT ?`
	args = append(args, limit)

	rows, err := d.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, wrap("list dns", err)
	}
	defer rows.Close()

	var out []DNSRecord
	for rows.Next() {
		var row DNSRecord
		if err := rows.Scan(&row.Owner, &row.RType, &row.Value, &row.TTL); err != nil {
			return nil, wrap("scan dns", err)
		}
		out = append(out, row)
	}
	return out, wrap("iterate dns", rows.Err())
}

// isNoRows reports database/sql's no-rows sentinel.
func isNoRows(err error) bool {
	return errors.Is(err, sql.ErrNoRows)
}

// dedupeJoin merges two pipe-packed value sets keeping first occurrence.
func dedupeJoin(existing, addition string) string {
	seen := map[string]bool{}
	var out []string
	for _, part := range append(splitPack(existing), splitPack(addition)...) {
		if part == "" || seen[part] {
			continue
		}
		seen[part] = true
		out = append(out, part)
	}
	return joinPack(out)
}
