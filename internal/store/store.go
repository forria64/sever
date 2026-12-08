// Package store owns the per-target SQLite databases: one file at
// <data>/sever/targets/<domain>.db, WAL mode, incremental upserts.
// A run never rewrites the database wholesale; every stage writes rows
// as they arrive so partial results survive cancel and restart.
package store

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unicode"

	_ "modernc.org/sqlite"
)

// Store opens and manages per-target databases.
type Store struct {
	targetsDir string
}

// New creates the store rooted at targetsDir, creating the directory
// when missing.
func New(targetsDir string) (*Store, error) {
	if err := os.MkdirAll(targetsDir, 0o755); err != nil {
		return nil, fmt.Errorf("creating targets dir: %w", err)
	}
	return &Store{targetsDir: targetsDir}, nil
}

// sanitizeDomain makes a domain safe as a filename: the server layer
// validates domains before they get here, so anything unsafe is a bug
// and fails loudly rather than silently mangling the path. The check
// set mirrors jobs.NormalizeDomain's forbidden characters, including
// the Unicode replacement rune that IDNA failures can leave behind.
func sanitizeDomain(domain string) (string, error) {
	cleaned := strings.ToLower(strings.TrimSuffix(domain, "."))
	if cleaned == "" {
		return "", fmt.Errorf("empty domain")
	}
	if strings.ContainsAny(cleaned, ` /\:*?"<>|@#%`) {
		return "", fmt.Errorf("unsafe domain %q", domain)
	}
	if strings.ContainsFunc(cleaned, func(r rune) bool {
		return r < 0x20 || r == 0x7f || r == unicode.ReplacementChar
	}) {
		return "", fmt.Errorf("unsafe domain %q", domain)
	}
	if strings.Contains(cleaned, "..") {
		return "", fmt.Errorf("unsafe domain %q", domain)
	}
	return cleaned, nil
}

// Open returns a database handle for the target domain, running the
// embedded migrations first. Callers own Close.
func (s *Store) Open(ctx context.Context, domain string) (*DB, error) {
	cleaned, err := sanitizeDomain(domain)
	if err != nil {
		return nil, err
	}
	path := filepath.Join(s.targetsDir, cleaned+".db")
	dsn := "file:" + path +
		"?_txlock=immediate&_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)" +
		"&_pragma=foreign_keys(1)&_pragma=synchronous(NORMAL)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("opening %s: %w", path, err)
	}
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("pinging %s: %w", path, err)
	}
	if err := migrate(ctx, db); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("migrating %s: %w", path, err)
	}
	return &DB{db: db}, nil
}

// Delete removes the target database file (WAL and SHM sidecars
// included). The run registry must have stopped any active run first.
func (s *Store) Delete(domain string) error {
	cleaned, err := sanitizeDomain(domain)
	if err != nil {
		return err
	}
	base := filepath.Join(s.targetsDir, cleaned+".db")
	for _, path := range []string{base, base + "-wal", base + "-shm"} {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("removing %s: %w", path, err)
		}
	}
	return nil
}

// List enumerates the stored target domains in lexicographic order.
func (s *Store) List() ([]string, error) {
	entries, err := os.ReadDir(s.targetsDir)
	if err != nil {
		return nil, fmt.Errorf("reading targets dir: %w", err)
	}
	var domains []string
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".db") {
			continue
		}
		domains = append(domains, strings.TrimSuffix(entry.Name(), ".db"))
	}
	return domains, nil
}

// DB is one target database.
type DB struct {
	db *sql.DB
}

// Close releases the handle.
func (d *DB) Close() error {
	return d.db.Close()
}
