// Package store owns the per-target SQLite databases: one directory
// per domain at <data>/sever/targets/<domain>/, holding target.db in
// WAL mode plus a content-addressed blobs subdirectory. A run never
// rewrites the database wholesale; every stage writes rows as they
// arrive so partial results survive cancel and restart.
package store

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"unicode"

	_ "modernc.org/sqlite"
)

// Store opens and manages per-target databases.
type Store struct {
	targetsDir string
	layoutMu   sync.Mutex
	logLimits  LogLimits
}

// New creates the store rooted at targetsDir, creating the directory
// when missing. Log limits are injected by the composition root through
// SetLogLimits before any target database opens.
func New(targetsDir string) (*Store, error) {
	if err := os.MkdirAll(targetsDir, 0o755); err != nil {
		return nil, fmt.Errorf("creating targets dir: %w", err)
	}
	return &Store{targetsDir: targetsDir}, nil
}

// SetLogLimits injects the shared log append caps for databases opened
// by this store. It must be called during bootstrap before databases
// open and rejects partial or non-positive values.
func (s *Store) SetLogLimits(limits LogLimits) error {
	if err := validateLogLimits(limits); err != nil {
		return err
	}
	s.logLimits = limits
	return nil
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
	if cleaned == "." || strings.Contains(cleaned, "..") {
		return "", fmt.Errorf("unsafe domain %q", domain)
	}
	if strings.ContainsAny(cleaned, ` /\:*?"<>|@#%`) {
		return "", fmt.Errorf("unsafe domain %q", domain)
	}
	if strings.ContainsFunc(cleaned, func(r rune) bool {
		return r < 0x20 || r == 0x7f || r == unicode.ReplacementChar
	}) {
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
	targetDir := filepath.Join(s.targetsDir, cleaned)
	path := filepath.Join(targetDir, "target.db")
	blobsDir := filepath.Join(targetDir, "blobs")

	s.layoutMu.Lock()
	err = func() error {
		defer s.layoutMu.Unlock()
		if err := migrateLegacyLayout(s.targetsDir, cleaned, targetDir, path); err != nil {
			return err
		}
		if err := os.MkdirAll(blobsDir, 0o755); err != nil {
			return fmt.Errorf("creating blobs dir for %s: %w", cleaned, err)
		}
		return nil
	}()
	if err != nil {
		return nil, err
	}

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
	if err := migrate(ctx, db, cleaned); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("migrating %s: %w", path, err)
	}
	info, err := os.Stat(path)
	if err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("stat %s: %w", path, err)
	}
	return &DB{
		db: db, domain: cleaned, blobsDir: blobsDir, logLimits: s.logLimits,
		sourcePath: path, sourceInfo: info,
	}, nil
}

// OpenReadOnly returns a read-only database handle for an existing
// target. It moves no files, creates no directories, applies no schema,
// and refuses a database whose schema version does not match this build.
func (s *Store) OpenReadOnly(ctx context.Context, domain string) (*DB, error) {
	cleaned, err := sanitizeDomain(domain)
	if err != nil {
		return nil, err
	}
	targetDir := filepath.Join(s.targetsDir, cleaned)
	path := filepath.Join(targetDir, "target.db")
	blobsDir := filepath.Join(targetDir, "blobs")
	if _, err := os.Stat(path); err != nil {
		if !os.IsNotExist(err) {
			return nil, fmt.Errorf("checking %s: %w", path, err)
		}
		legacyPath := filepath.Join(s.targetsDir, cleaned+".db")
		if _, legacyErr := os.Stat(legacyPath); legacyErr == nil {
			path = legacyPath
		} else if !os.IsNotExist(legacyErr) {
			return nil, fmt.Errorf("checking %s: %w", legacyPath, legacyErr)
		} else {
			return nil, fmt.Errorf("target database %s does not exist", path)
		}
	}
	dsn := "file:" + path +
		"?mode=ro&_pragma=busy_timeout(5000)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("opening %s: %w", path, err)
	}
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("pinging %s: %w", path, err)
	}
	if err := verifySchemaVersion(ctx, db); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("checking %s: %w", path, err)
	}
	info, err := os.Stat(path)
	if err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("stat %s: %w", path, err)
	}
	return &DB{
		db: db, domain: cleaned, blobsDir: blobsDir, logLimits: s.logLimits,
		sourcePath: path, sourceInfo: info,
	}, nil
}

// migrateLegacyLayout moves a flat <domain>.db database and its WAL/SHM
// sidecars into the per-domain directory. Sidecars move first so an
// interrupted migration leaves the legacy database in place and can be
// retried on the next open.
func migrateLegacyLayout(targetsDir, cleaned, targetDir, targetPath string) error {
	legacyBase := filepath.Join(targetsDir, cleaned+".db")
	legacyExists, err := pathExists(legacyBase)
	if err != nil {
		return err
	}
	targetExists, err := pathExists(targetPath)
	if err != nil {
		return err
	}
	if legacyExists && targetExists {
		return fmt.Errorf("both legacy %s and %s exist; resolve the duplicate before opening %s",
			legacyBase, targetPath, cleaned)
	}
	if !legacyExists {
		return nil
	}
	if err := os.MkdirAll(targetDir, 0o755); err != nil {
		return fmt.Errorf("creating target dir for %s: %w", cleaned, err)
	}
	for _, suffix := range []string{"-wal", "-shm"} {
		if err := moveIfExists(legacyBase+suffix, targetPath+suffix); err != nil {
			return fmt.Errorf("migrating %s%s: %w", cleaned, suffix, err)
		}
	}
	if err := moveIfExists(legacyBase, targetPath); err != nil {
		return fmt.Errorf("migrating %s: %w", cleaned, err)
	}
	return nil
}

func pathExists(path string) (bool, error) {
	if _, err := os.Stat(path); err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, fmt.Errorf("stat %s: %w", path, err)
	}
	return true, nil
}

func moveIfExists(source, destination string) error {
	if err := os.Rename(source, destination); err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	return nil
}

// Delete removes the target directory (database, blobs, and sidecars
// included) plus any remaining legacy flat database files. The run
// registry must have stopped any active run first.
func (s *Store) Delete(domain string) error {
	cleaned, err := sanitizeDomain(domain)
	if err != nil {
		return err
	}
	targetDir := filepath.Join(s.targetsDir, cleaned)
	if err := os.RemoveAll(targetDir); err != nil {
		return fmt.Errorf("removing %s: %w", targetDir, err)
	}
	legacyBase := filepath.Join(s.targetsDir, cleaned+".db")
	for _, path := range []string{legacyBase, legacyBase + "-wal", legacyBase + "-shm"} {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("removing %s: %w", path, err)
		}
	}
	return nil
}

// Exists reports whether the target already has stored state. It does
// not create directories or a database.
func (s *Store) Exists(domain string) (bool, error) {
	cleaned, err := sanitizeDomain(domain)
	if err != nil {
		return false, err
	}
	targetDB := filepath.Join(s.targetsDir, cleaned, "target.db")
	if _, err := os.Stat(targetDB); err == nil {
		return true, nil
	} else if !os.IsNotExist(err) {
		return false, err
	}
	legacyDB := filepath.Join(s.targetsDir, cleaned+".db")
	if _, err := os.Stat(legacyDB); err == nil {
		return true, nil
	} else if !os.IsNotExist(err) {
		return false, err
	}
	return false, nil
}

// List enumerates the stored target domains in lexicographic order.
func (s *Store) List() ([]string, error) {
	entries, err := os.ReadDir(s.targetsDir)
	if err != nil {
		return nil, fmt.Errorf("reading targets dir: %w", err)
	}
	seen := map[string]bool{}
	var domains []string
	add := func(domain string) {
		if domain == "" || seen[domain] {
			return
		}
		seen[domain] = true
		domains = append(domains, domain)
	}
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() {
			if _, err := os.Stat(filepath.Join(s.targetsDir, name, "target.db")); err == nil {
				add(name)
			}
			continue
		}
		if strings.HasSuffix(name, ".db") {
			add(strings.TrimSuffix(name, ".db"))
		}
	}
	return domains, nil
}

// DB is one target database.
type DB struct {
	db         *sql.DB
	domain     string
	blobsDir   string
	logLimits  LogLimits
	sourcePath string
	sourceInfo os.FileInfo
}

// IsCurrent reports whether the database file this handle opened still
// names the file at the same path, so a cached reader can notice deletion
// or replacement.
func (d *DB) IsCurrent() bool {
	if d.sourcePath == "" || d.sourceInfo == nil {
		return true
	}
	info, err := os.Stat(d.sourcePath)
	if err != nil {
		return false
	}
	return os.SameFile(d.sourceInfo, info)
}

// Close releases the handle.
func (d *DB) Close() error {
	return d.db.Close()
}
