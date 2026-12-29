package store

import (
	"context"
)

// CVEOrigin links one CVE to a host or IP product origin.
type CVEOrigin struct {
	CVEID            string
	OriginKind       string
	OriginKey        string
	Product          string
	Version          string
	Source           string
	EvidenceURL      string
	FirstRunID       int64
	LastChangedRunID int64
}

// UpsertCVEOrigins records CVE origins for one run. Duplicate origins in
// one batch collapse to one row per primary key, and the stored
// evidence URL is the lexicographically smallest non-empty URL seen for
// that key, so it never flips between runs; existing origins keep their
// first-run stamp and update last_changed only when that URL changes.
func (d *DB) UpsertCVEOrigins(ctx context.Context, origins []CVEOrigin, runID int64) error {
	keyed := map[[6]string]CVEOrigin{}
	for _, origin := range origins {
		key := [6]string{
			origin.CVEID, origin.OriginKind, origin.OriginKey,
			origin.Product, origin.Version, origin.Source,
		}
		current, ok := keyed[key]
		if !ok {
			keyed[key] = origin
			continue
		}
		if preferEvidenceURL(origin.EvidenceURL, current.EvidenceURL) {
			current.EvidenceURL = origin.EvidenceURL
			keyed[key] = current
		}
	}
	tx, err := d.db.BeginTx(ctx, nil)
	if err != nil {
		return wrap("begin cve origins", err)
	}
	defer func() { _ = tx.Rollback() }()
	for _, origin := range keyed {
		_, err := tx.ExecContext(ctx,
			`INSERT INTO cve_origins (cve_id, origin_kind, origin_key, product, version,
			                           source, evidence_url, first_run_id, last_changed_run_id)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
			 ON CONFLICT(cve_id, origin_kind, origin_key, product, version, source)
			 DO UPDATE SET
			   last_changed_run_id = CASE
			     WHEN excluded.evidence_url <> '' AND
			          (cve_origins.evidence_url = '' OR
			           excluded.evidence_url < cve_origins.evidence_url)
			     THEN excluded.last_changed_run_id
			     ELSE cve_origins.last_changed_run_id END,
			   evidence_url = CASE
			     WHEN cve_origins.evidence_url = '' THEN excluded.evidence_url
			     WHEN excluded.evidence_url = '' THEN cve_origins.evidence_url
			     WHEN excluded.evidence_url < cve_origins.evidence_url THEN excluded.evidence_url
			     ELSE cve_origins.evidence_url END`, 
			origin.CVEID, origin.OriginKind, origin.OriginKey, origin.Product,
			origin.Version, origin.Source, origin.EvidenceURL, runID, runID)
		if err != nil {
			return wrap("upsert cve origin", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return wrap("commit cve origins", err)
	}
	return nil
}

func preferEvidenceURL(candidate, current string) bool {
	if candidate == "" {
		return false
	}
	if current == "" {
		return true
	}
	return candidate < current
}
