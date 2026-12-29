package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
)

const (
	// StoredAssetKindBundle is the kind of a stored JavaScript bundle.
	StoredAssetKindBundle = "bundle"
	// StoredAssetKindMap is the kind of a stored source map.
	StoredAssetKindMap = "map"
)

var blobFileLocks sync.Map

// lockBlobs returns the process-wide lock for one blobs directory so
// separate DB handles sharing a target serialize blob writes and cleanup.
// Entries live for the process lifetime and are bounded by distinct
// target directories opened.
func lockBlobs(blobsDir string) *sync.Mutex {
	key := filepath.Clean(blobsDir)
	if absolute, err := filepath.Abs(key); err == nil {
		key = absolute
	}
	lock := &sync.Mutex{}
	actual, _ := blobFileLocks.LoadOrStore(key, lock)
	return actual.(*sync.Mutex)
}

// HashBlob returns the hex sha256 used as the content-addressed blob name.
func HashBlob(body []byte) string {
	digest := sha256.Sum256(body)
	return hex.EncodeToString(digest[:])
}

func validBlobHash(hash string) bool {
	if len(hash) != sha256.Size*2 {
		return false
	}
	for i := 0; i < len(hash); i++ {
		c := hash[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func (d *DB) openBlobRoot(hash string) (*os.Root, error) {
	if !validBlobHash(hash) {
		return nil, fmt.Errorf("invalid blob hash %q", hash)
	}
	root, err := os.OpenRoot(d.blobsDir)
	if err != nil {
		return nil, fmt.Errorf("opening blobs dir: %w", err)
	}
	return root, nil
}

// CheckBlob verifies a stored blob exists and is readable.
func (d *DB) CheckBlob(hash string) error {
	root, err := d.openBlobRoot(hash)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	file, err := root.Open(hash)
	if err != nil {
		return fmt.Errorf("opening blob %s: %w", hash, err)
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("closing blob %s: %w", hash, err)
	}
	return nil
}

// ReadBlob reads one stored body by its validated content hash.
func (d *DB) ReadBlob(hash string) ([]byte, error) {
	root, err := d.openBlobRoot(hash)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	body, err := root.ReadFile(hash)
	if err != nil {
		return nil, fmt.Errorf("reading blob %s: %w", hash, err)
	}
	return body, nil
}

// StoredAsset is one stored bundle or source map body selected for pull.
type StoredAsset struct {
	Kind       string
	BundleURL  string
	MapURL     string
	BlobHash   string
	SizeBytes  int64
	StatusCode int
	Bundler    string
}

// ListStoredAssets returns stored bundle and source map rows with a
// non-empty blob hash in deterministic order.
func (d *DB) ListStoredAssets(ctx context.Context, query string, limit int) ([]StoredAsset, error) {
	bundleQuery := `SELECT 'bundle' AS kind, url AS bundle_url, '' AS map_url,
	                       blob_hash, size_bytes, status_code, bundler
	                FROM js_bundles WHERE blob_hash <> ''`
	mapQuery := `SELECT 'map' AS kind, bundle_url, map_url,
	                    blob_hash, size_bytes, status_code, '' AS bundler
	             FROM js_source_maps WHERE blob_hash <> ''`
	args := []any{}
	if query != "" {
		like := "%" + escapeLike(query) + "%"
		bundleQuery += ` AND (url LIKE ? ESCAPE '\' OR bundle_host LIKE ? ESCAPE '\')`
		args = append(args, like, like)
		mapQuery += ` AND (bundle_url LIKE ? ESCAPE '\' OR map_url LIKE ? ESCAPE '\')`
		args = append(args, like, like)
	}
	sqlQuery := bundleQuery + " UNION ALL " + mapQuery +
		" ORDER BY bundle_url, kind LIMIT ?"
	args = append(args, limit)
	rows, err := d.db.QueryContext(ctx, sqlQuery, args...)
	if err != nil {
		return nil, wrap("list stored assets", err)
	}
	defer rows.Close()

	var out []StoredAsset
	for rows.Next() {
		var row StoredAsset
		if err := rows.Scan(&row.Kind, &row.BundleURL, &row.MapURL,
			&row.BlobHash, &row.SizeBytes, &row.StatusCode, &row.Bundler); err != nil {
			return nil, wrap("scan stored asset", err)
		}
		out = append(out, row)
	}
	return out, wrap("iterate stored assets", rows.Err())
}

// StoreBundle writes one bundle row and optionally stores its body.
// A blob filesystem failure still writes the metadata row and is
// returned alongside stored=false so callers can log it and continue;
// an existing row keeps its last good blob hash and stored bytes.
func (d *DB) StoreBundle(
	ctx context.Context, bundle Bundle, body []byte, storeBody bool,
	budget int64, runID int64,
) (bool, error) {
	if bundle.URL == "" {
		return false, fmt.Errorf("store bundle: empty URL")
	}
	if len(body) > 0 {
		bundle.BodyHash = HashBlob(body)
	} else {
		bundle.BodyHash = ""
	}
	upsert := func(
		ctx context.Context, tx *sql.Tx, blobHash string, size int64,
		stored bool, previousHash string, previousSize int64,
	) error {
		if stored {
			bundle.BlobHash = blobHash
			bundle.SizeBytes = size
		} else if previousHash != "" {
			bundle.BlobHash = previousHash
			bundle.SizeBytes = previousSize
		} else {
			bundle.BlobHash = ""
			bundle.SizeBytes = 0
		}
		return upsertBundle(ctx, tx, bundle, runID)
	}
	oldState := func(ctx context.Context, tx *sql.Tx) (string, int64, error) {
		return blobStateForTx(ctx, tx, bundleBlobHashQuery, bundle.URL, "bundle")
	}
	return d.storeBlobRow(ctx, "bundle", oldState, upsert, body, storeBody, budget)
}

// StoreSourceMap writes one source map row and optionally stores its
// body. A blob filesystem failure still writes the metadata row and is
// returned alongside stored=false so callers can log it and continue;
// an existing row keeps its last good blob hash and stored bytes.
func (d *DB) StoreSourceMap(
	ctx context.Context, record SourceMap, body []byte, storeBody bool, budget int64,
	runID int64,
) (bool, error) {
	if record.BundleURL == "" {
		return false, fmt.Errorf("store source map: empty bundle URL")
	}
	upsert := func(
		ctx context.Context, tx *sql.Tx, blobHash string, size int64,
		stored bool, previousHash string, previousSize int64,
	) error {
		if stored {
			record.BlobHash = blobHash
			record.SizeBytes = size
		} else if previousHash != "" {
			record.BlobHash = previousHash
			record.SizeBytes = previousSize
		} else {
			record.BlobHash = ""
			record.SizeBytes = 0
		}
		return upsertSourceMap(ctx, tx, record, runID)
	}
	oldState := func(ctx context.Context, tx *sql.Tx) (string, int64, error) {
		return blobStateForTx(ctx, tx, sourceMapBlobHashQuery, record.BundleURL, "source map")
	}
	return d.storeBlobRow(ctx, "source map", oldState, upsert, body, storeBody, budget)
}

func (d *DB) storeBlobRow(
	ctx context.Context, kind string,
	oldState func(context.Context, *sql.Tx) (string, int64, error),
	upsert func(context.Context, *sql.Tx, string, int64, bool, string, int64) error,
	body []byte, storeBody bool, budget int64,
) (bool, error) {
	lock := lockBlobs(d.blobsDir)
	lock.Lock()
	defer lock.Unlock()

	tx, err := d.db.BeginTx(ctx, nil)
	if err != nil {
		return false, wrap("begin "+kind+" transaction", err)
	}
	defer func() { _ = tx.Rollback() }()

	previousHash, previousSize, err := oldState(ctx, tx)
	if err != nil {
		return false, err
	}
	blobHash, size, stored, created, blobErr, err := d.stageBlob(
		ctx, tx, body, storeBody, budget, previousHash)
	if err != nil {
		return false, err
	}
	if err := upsert(ctx, tx, blobHash, size, stored, previousHash, previousSize); err != nil {
		d.cleanupFailedBlob(blobHash, created)
		return false, err
	}
	removeHash, err := unreferencedOldBlob(ctx, tx, previousHash)
	if err != nil {
		d.cleanupFailedBlob(blobHash, created)
		return false, err
	}
	if err := tx.Commit(); err != nil {
		d.cleanupFailedBlob(blobHash, created)
		return false, wrap("commit "+kind+" transaction", err)
	}
	if removeHash != "" {
		if err := removeBlobFile(d.blobsDir, removeHash); err != nil {
			return stored, err
		}
	}
	return stored, blobErr
}

// DeleteSourceMap removes a source map row and its unreferenced blob.
func (d *DB) DeleteSourceMap(ctx context.Context, bundleURL string) error {
	if bundleURL == "" {
		return nil
	}
	lock := lockBlobs(d.blobsDir)
	lock.Lock()
	defer lock.Unlock()

	tx, err := d.db.BeginTx(ctx, nil)
	if err != nil {
		return wrap("begin source map delete", err)
	}
	defer func() { _ = tx.Rollback() }()

	var oldHash string
	err = tx.QueryRowContext(ctx,
		`SELECT blob_hash FROM js_source_maps WHERE bundle_url = ?`, bundleURL).Scan(&oldHash)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return wrap("reading source map blob hash", err)
	}
	if _, err := tx.ExecContext(ctx,
		`DELETE FROM js_source_maps WHERE bundle_url = ?`, bundleURL); err != nil {
		return wrap("delete source map", err)
	}
	removeHash, err := unreferencedOldBlob(ctx, tx, oldHash)
	if err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return wrap("commit source map delete", err)
	}
	if removeHash != "" {
		return removeBlobFile(d.blobsDir, removeHash)
	}
	return nil
}

func (d *DB) stageBlob(
	ctx context.Context, tx *sql.Tx, body []byte, storeBody bool, budget int64, previousHash string,
) (hash string, size int64, stored bool, created bool, blobErr error, err error) {
	if !storeBody || len(body) == 0 {
		return "", 0, false, false, nil, nil
	}
	hash = HashBlob(body)
	size = int64(len(body))
	referenced, err := blobReferencedTx(ctx, tx, hash)
	if err != nil {
		return "", 0, false, false, nil, err
	}
	if !referenced {
		if budget <= 0 {
			return hash, size, false, false, nil, nil
		}
		used, err := blobUsageTx(ctx, tx)
		if err != nil {
			return "", 0, false, false, nil, err
		}
		reclaim, err := reclaimableBlobBytesTx(ctx, tx, previousHash, hash)
		if err != nil {
			return "", 0, false, false, nil, err
		}
		if used-reclaim+size > budget {
			return hash, size, false, false, nil, nil
		}
	}
	created, err = writeBlobFile(d.blobsDir, hash, body)
	if err != nil {
		return hash, size, false, false, err, nil
	}
	return hash, size, true, created, nil, nil
}

func reclaimableBlobBytesTx(ctx context.Context, tx *sql.Tx, previousHash, newHash string) (int64, error) {
	if previousHash == "" || previousHash == newHash {
		return 0, nil
	}
	var count int
	var size int64
	err := tx.QueryRowContext(ctx,
		`SELECT COUNT(*), COALESCE(MAX(size_bytes), 0)
		 FROM (
		     SELECT blob_hash, size_bytes FROM js_bundles WHERE blob_hash = ?
		     UNION ALL
		     SELECT blob_hash, size_bytes FROM js_source_maps WHERE blob_hash = ?
		 )`, previousHash, previousHash).Scan(&count, &size)
	if err != nil {
		return 0, wrap("reading replaced blob references", err)
	}
	if count != 1 {
		return 0, nil
	}
	return size, nil
}

func writeBlobFile(blobsDir, hash string, body []byte) (bool, error) {
	path := filepath.Join(blobsDir, hash)
	if _, err := os.Stat(path); err == nil {
		return false, nil
	} else if !os.IsNotExist(err) {
		return false, fmt.Errorf("stat blob %s: %w", hash, err)
	}
	temp, err := os.CreateTemp(blobsDir, ".blob-*")
	if err != nil {
		return false, fmt.Errorf("creating temp blob: %w", err)
	}
	tempName := temp.Name()
	fail := func(cause error) (bool, error) {
		_ = temp.Close()
		_ = os.Remove(tempName)
		return false, cause
	}
	if _, err := temp.Write(body); err != nil {
		return fail(fmt.Errorf("writing blob %s: %w", hash, err))
	}
	if err := temp.Sync(); err != nil {
		return fail(fmt.Errorf("syncing blob %s: %w", hash, err))
	}
	if err := temp.Close(); err != nil {
		_ = os.Remove(tempName)
		return false, fmt.Errorf("closing blob %s: %w", hash, err)
	}
	if err := os.Rename(tempName, path); err != nil {
		_ = os.Remove(tempName)
		return false, fmt.Errorf("renaming blob %s: %w", hash, err)
	}
	return true, nil
}

func removeBlobFile(blobsDir, hash string) error {
	if hash == "" {
		return nil
	}
	if !validBlobHash(hash) {
		return fmt.Errorf("invalid blob hash %q", hash)
	}
	if err := os.Remove(filepath.Join(blobsDir, hash)); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("removing blob %s: %w", hash, err)
	}
	return nil
}

func (d *DB) cleanupFailedBlob(hash string, created bool) {
	if created {
		_ = removeBlobFile(d.blobsDir, hash)
	}
}

const (
	bundleBlobHashQuery    = `SELECT blob_hash, size_bytes FROM js_bundles WHERE url = ?`
	sourceMapBlobHashQuery = `SELECT blob_hash, size_bytes FROM js_source_maps WHERE bundle_url = ?`
)

func blobStateForTx(
	ctx context.Context, tx *sql.Tx, query, key, label string,
) (string, int64, error) {
	var hash string
	var size int64
	err := tx.QueryRowContext(ctx, query, key).Scan(&hash, &size)
	if errors.Is(err, sql.ErrNoRows) {
		return "", 0, nil
	}
	if err != nil {
		return "", 0, wrap("reading "+label+" blob state", err)
	}
	return hash, size, nil
}

func blobReferencedTx(ctx context.Context, tx *sql.Tx, hash string) (bool, error) {
	if hash == "" {
		return false, nil
	}
	var exists int
	err := tx.QueryRowContext(ctx,
		`SELECT EXISTS(SELECT 1 FROM js_bundles WHERE blob_hash = ?)
		     OR EXISTS(SELECT 1 FROM js_source_maps WHERE blob_hash = ?)`,
		hash, hash).Scan(&exists)
	if err != nil {
		return false, wrap("checking blob references", err)
	}
	return exists == 1, nil
}

func blobUsageTx(ctx context.Context, tx *sql.Tx) (int64, error) {
	var used int64
	err := tx.QueryRowContext(ctx,
		`SELECT COALESCE(SUM(size_bytes), 0) FROM (
		     SELECT blob_hash, MAX(size_bytes) AS size_bytes
		     FROM (
		         SELECT blob_hash, size_bytes FROM js_bundles WHERE blob_hash <> ''
		         UNION ALL
		         SELECT blob_hash, size_bytes FROM js_source_maps WHERE blob_hash <> ''
		     )
		     GROUP BY blob_hash
		 )`).Scan(&used)
	if err != nil {
		return 0, wrap("reading blob usage", err)
	}
	return used, nil
}

func unreferencedOldBlob(ctx context.Context, tx *sql.Tx, oldHash string) (string, error) {
	if oldHash == "" {
		return "", nil
	}
	referenced, err := blobReferencedTx(ctx, tx, oldHash)
	if err != nil {
		return "", err
	}
	if referenced {
		return "", nil
	}
	return oldHash, nil
}
