package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/forria64/sever/internal/jobs"
	"github.com/forria64/sever/internal/store"
)

const (
	manifestName   = "manifest.json"
	pullTempPrefix = ".pull-"
)

type pullBundlesInput struct {
	Domain    string `json:"domain" jsonschema:"the target domain"`
	Dir       string `json:"dir" jsonschema:"required local directory to write bundles and maps into"`
	Query     string `json:"query,omitempty" jsonschema:"optional host or URL substring filter"`
	Limit     int    `json:"limit,omitempty" jsonschema:"row cap, defaults to storage.max_section_records"`
	Overwrite bool   `json:"overwrite,omitempty" jsonschema:"replace existing output files when true"`
}

type pullBundlesOutput struct {
	Domain    string `json:"domain"`
	Dir       string `json:"dir"`
	Bundles   int    `json:"bundles"`
	Maps      int    `json:"maps"`
	Bytes     int64  `json:"bytes"`
	Manifest  string `json:"manifest"`
	Truncated bool   `json:"truncated,omitempty"`
}

type pullManifest struct {
	Domain string              `json:"domain"`
	Files  []pullManifestEntry `json:"files"`
}

type pullManifestEntry struct {
	Kind       string `json:"kind"`
	BundleURL  string `json:"bundle_url"`
	MapURL     string `json:"map_url,omitempty"`
	Path       string `json:"path"`
	SHA256     string `json:"sha256"`
	Bytes      int64  `json:"bytes"`
	StatusCode int    `json:"status_code,omitempty"`
	Bundler    string `json:"bundler,omitempty"`
}

type stagedFile struct {
	relative string
	temp     string
}

func (s *Server) pullBundles(
	ctx context.Context, _ *mcp.CallToolRequest, input pullBundlesInput,
) (*mcp.CallToolResult, pullBundlesOutput, error) {
	domain, err := jobs.NormalizeDomain(input.Domain)
	if err != nil {
		return refusedResult(ReasonInvalidDomain, input.Domain, err.Error()), pullBundlesOutput{}, nil
	}
	domainName := string(domain)
	dir := strings.TrimSpace(input.Dir)
	if dir == "" || strings.ContainsRune(dir, '\x00') {
		return refusedResult(ReasonInvalidDir, domainName,
			"dir must name a local output directory"), pullBundlesOutput{}, nil
	}
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return refusedResult(ReasonInvalidDir, domainName,
			fmt.Sprintf("dir %q cannot be resolved: %v", dir, err)), pullBundlesOutput{}, nil
	}
	dir = filepath.Clean(absDir)
	resolvedDir, err := validateOutputDir(dir)
	if err != nil {
		return refusedResult(ReasonInvalidDir, domainName, err.Error()), pullBundlesOutput{}, nil
	}
	dir = resolvedDir
	maxRecords := s.Config.Storage.MaxSectionRecords
	limit := input.Limit
	if limit <= 0 || limit > maxRecords {
		limit = maxRecords
	}
	domains, err := s.Store.List()
	if err != nil {
		return failedResult(err, domainName), pullBundlesOutput{}, nil
	}
	if !slices.Contains(domains, domainName) {
		return refusedResult(ReasonNoRuns, domainName,
			fmt.Sprintf("no stored target for %s", domainName)), pullBundlesOutput{}, nil
	}

	db, err := s.Store.Open(ctx, domainName)
	if err != nil {
		return failedResult(err, domainName), pullBundlesOutput{}, nil
	}
	defer func() { _ = db.Close() }()

	assets, err := db.ListStoredAssets(ctx, input.Query, limit+1)
	if err != nil {
		return failedResult(err, domainName), pullBundlesOutput{}, nil
	}
	truncated := false
	if len(assets) > limit {
		assets = assets[:limit]
		truncated = true
	}
	for _, asset := range assets {
		if err := db.CheckBlob(asset.BlobHash); err != nil {
			message := fmt.Sprintf("stored blob for %s unavailable (%s)", asset.BundleURL, asset.BlobHash)
			return failedResultWithMessage(err, domainName, message), pullBundlesOutput{}, nil
		}
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return failedResult(err, domainName), pullBundlesOutput{}, nil
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return failedResult(err, domainName), pullBundlesOutput{}, nil
	}
	defer func() { _ = root.Close() }()
	if exists, statErr := rootPathExists(root, manifestName); statErr != nil {
		return failedResult(statErr, domainName), pullBundlesOutput{}, nil
	} else if exists && !input.Overwrite {
		return refusedResult(ReasonInvalidInput, domainName,
				fmt.Sprintf("output file %q already exists; pass overwrite=true", manifestName)),
			pullBundlesOutput{}, nil
	}

	claimedBy := map[string]string{}
	bundlePaths := map[string]string{}
	entries := make([]pullManifestEntry, 0, len(assets))
	staged := make([]stagedFile, 0, len(assets)+1)
	cleanup := func() {
		for _, file := range staged {
			_ = root.Remove(filepath.FromSlash(file.temp))
		}
	}
	output := pullBundlesOutput{Domain: domainName, Dir: dir, Truncated: truncated}
	for _, asset := range assets {
		planned, ownerKey, err := assetRelativePath(asset)
		if err != nil {
			cleanup()
			return failedResult(err, domainName), pullBundlesOutput{}, nil
		}
		if asset.Kind == store.StoredAssetKindMap {
			if bundlePath, ok := bundlePaths[asset.BundleURL]; ok {
				planned = bundlePath + ".map"
			} else {
				// Companion bundle absent from this pull: derive the
				// path from the map's own URL so the location stays
				// stable no matter what else the query selected.
				planned, ownerKey, err = mapRelativePath(asset)
				if err != nil {
					cleanup()
					return failedResult(err, domainName), pullBundlesOutput{}, nil
				}
			}
		}
		relative := uniqueRelativePath(planned, ownerKey, claimedBy)
		if exists, statErr := rootPathExists(root, relative); statErr != nil {
			cleanup()
			return failedResult(statErr, domainName), pullBundlesOutput{}, nil
		} else if exists && !input.Overwrite {
			cleanup()
			return refusedResult(ReasonInvalidInput, domainName,
					fmt.Sprintf("output file %q already exists; pass overwrite=true", relative)),
				pullBundlesOutput{}, nil
		}
		if asset.Kind == store.StoredAssetKindBundle {
			bundlePaths[asset.BundleURL] = relative
		}
		body, err := db.ReadBlob(asset.BlobHash)
		if err != nil {
			cleanup()
			message := fmt.Sprintf("stored blob for %s unavailable (%s)", asset.BundleURL, asset.BlobHash)
			return failedResultWithMessage(err, domainName, message), pullBundlesOutput{}, nil
		}
		if digest := store.HashBlob(body); digest != asset.BlobHash {
			cleanup()
			message := fmt.Sprintf("stored blob for %s (%s) failed hash check", asset.BundleURL, asset.BlobHash)
			return failedResultWithMessage(
				fmt.Errorf("%s", message), domainName, message), pullBundlesOutput{}, nil
		}
		temp, err := stageRootFile(root, relative, body)
		if err != nil {
			cleanup()
			return failedResult(err, domainName), pullBundlesOutput{}, nil
		}
		staged = append(staged, stagedFile{relative: relative, temp: temp})
		entries = append(entries, pullManifestEntry{
			Kind: asset.Kind, BundleURL: asset.BundleURL, MapURL: asset.MapURL,
			Path: relative, SHA256: asset.BlobHash, Bytes: int64(len(body)),
			StatusCode: asset.StatusCode, Bundler: asset.Bundler,
		})
		output.Bytes += int64(len(body))
		if asset.Kind == store.StoredAssetKindMap {
			output.Maps++
		} else {
			output.Bundles++
		}
	}
	manifestBody, err := json.MarshalIndent(pullManifest{
		Domain: domainName, Files: entries,
	}, "", "  ")
	if err != nil {
		cleanup()
		return failedResult(err, domainName), pullBundlesOutput{}, nil
	}
	manifestBody = append(manifestBody, '\n')
	temp, err := stageRootFile(root, manifestName, manifestBody)
	if err != nil {
		cleanup()
		return failedResult(err, domainName), pullBundlesOutput{}, nil
	}
	staged = append(staged, stagedFile{relative: manifestName, temp: temp})
	if err := commitRootFiles(root, staged); err != nil {
		return failedResult(err, domainName), pullBundlesOutput{}, nil
	}
	output.Manifest = filepath.Join(dir, manifestName)
	return nil, output, nil
}

func assetRelativePath(asset store.StoredAsset) (planned, ownerKey string, err error) {
	parsed, parseErr := url.Parse(asset.BundleURL)
	if parseErr != nil || parsed.Host == "" {
		return "", "", fmt.Errorf("invalid stored URL %q", asset.BundleURL)
	}
	planned = path.Join(
		sanitizePathPart(strings.ToLower(parsed.Host)), sanitizedURLPath(parsed.Path))
	if asset.Kind == store.StoredAssetKindMap {
		return planned + ".map", "map:" + asset.BundleURL, nil
	}
	return planned, "bundle:" + asset.BundleURL, nil
}

// mapRelativePath plans a pulled map from its own map URL, used when
// the companion bundle is not part of the same pull.
func mapRelativePath(asset store.StoredAsset) (planned, ownerKey string, err error) {
	parsed, parseErr := url.Parse(asset.MapURL)
	if parseErr != nil || parsed.Host == "" {
		return "", "", fmt.Errorf("invalid stored map URL %q", asset.MapURL)
	}
	return path.Join(
		sanitizePathPart(strings.ToLower(parsed.Host)), sanitizedURLPath(parsed.Path),
	), "map:" + asset.BundleURL, nil
}

func sanitizedURLPath(rawPath string) string {
	rawPath = strings.TrimPrefix(rawPath, "/")
	segments := make([]string, 0)
	for _, segment := range strings.Split(rawPath, "/") {
		if segment == "" {
			continue
		}
		segments = append(segments, sanitizePathPart(segment))
	}
	if len(segments) == 0 {
		return "index.js"
	}
	return path.Join(segments...)
}

func sanitizePathPart(part string) string {
	if part == "." || part == ".." {
		return "_"
	}
	var out strings.Builder
	for _, r := range part {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') ||
			(r >= '0' && r <= '9') || r == '.' || r == '-' || r == '_' {
			out.WriteRune(r)
			continue
		}
		out.WriteByte('_')
	}
	if out.Len() == 0 {
		return "_"
	}
	return out.String()
}

// uniqueRelativePath allocates one output path per asset. claimedBy
// maps every finally chosen path to the owner key that claimed it, so
// an asset re-claims its own path while a different asset colliding
// with it gets a disambiguated one.
func uniqueRelativePath(base, ownerKey string, claimedBy map[string]string) string {
	if owner, ok := claimedBy[base]; ok && owner == ownerKey {
		return base
	}
	if _, ok := claimedBy[base]; !ok && !pathConflicts(base, claimedBy) {
		claimedBy[base] = ownerKey
		return base
	}
	suffix := store.HashBlob([]byte(ownerKey))[:8]
	extension := path.Ext(base)
	stem := strings.TrimSuffix(base, extension)
	segments := strings.Split(base, "/")
	for attempt := 1; ; attempt++ {
		tag := suffix
		if attempt > 1 {
			tag = fmt.Sprintf("%s-%d", suffix, attempt)
		}
		candidate := stem + "-" + tag + extension
		if _, exists := claimedBy[candidate]; !exists && !pathConflicts(candidate, claimedBy) {
			claimedBy[candidate] = ownerKey
			return candidate
		}
		first := segments[0] + "-" + tag
		candidate = path.Join(append([]string{first}, segments[1:]...)...)
		if _, exists := claimedBy[candidate]; !exists && !pathConflicts(candidate, claimedBy) {
			claimedBy[candidate] = ownerKey
			return candidate
		}
	}
}

func pathConflicts(candidate string, used map[string]string) bool {
	if candidate == manifestName || strings.HasPrefix(candidate, manifestName+"/") {
		return true
	}
	prefix := candidate + "/"
	for existing := range used {
		if existing == candidate || strings.HasPrefix(existing, prefix) ||
			strings.HasPrefix(candidate, existing+"/") {
			return true
		}
	}
	return false
}

func stageRootFile(root *os.Root, relative string, body []byte) (string, error) {
	native := filepath.FromSlash(relative)
	parent := filepath.Dir(native)
	if parent != "." {
		if err := root.MkdirAll(parent, 0o750); err != nil {
			return "", fmt.Errorf("creating output dir for %s: %w", relative, err)
		}
	}
	var suffix [8]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		return "", fmt.Errorf("selecting temp name for %s: %w", relative, err)
	}
	tempRel := path.Join(path.Dir(relative), pullTempPrefix+hex.EncodeToString(suffix[:])+".tmp")
	tempNative := filepath.FromSlash(tempRel)
	file, err := root.OpenFile(tempNative, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", fmt.Errorf("creating temp file for %s: %w", relative, err)
	}
	if _, err := file.Write(body); err != nil {
		_ = file.Close()
		_ = root.Remove(tempNative)
		return "", fmt.Errorf("writing output %s: %w", relative, err)
	}
	if err := file.Close(); err != nil {
		_ = root.Remove(tempNative)
		return "", fmt.Errorf("closing output %s: %w", relative, err)
	}
	return tempRel, nil
}

// rootPathExists reports whether a path already exists inside the root.
func rootPathExists(root *os.Root, relative string) (bool, error) {
	file, err := root.Open(filepath.FromSlash(relative))
	if err == nil {
		_ = file.Close()
		return true, nil
	}
	if os.IsNotExist(err) {
		return false, nil
	}
	return false, err
}

// validateOutputDir resolves symlinked ancestors of dir and rejects a
// symlinked or non-directory target path. Ancestor symlinks are normal
// on machines with a relocated home or temp directory and are resolved
// rather than refused; the target itself may not be a symlink so the
// os.Root opened for writes never retargets.
func validateOutputDir(dir string) (string, error) {
	if info, err := os.Lstat(dir); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("dir %q must not be a symlink", dir)
		}
		if !info.IsDir() {
			return "", fmt.Errorf("dir %q is not a directory", dir)
		}
		resolved, err := filepath.EvalSymlinks(dir)
		if err != nil {
			return "", fmt.Errorf("resolving dir %q: %w", dir, err)
		}
		return resolved, nil
	} else if !os.IsNotExist(err) {
		return "", fmt.Errorf("inspecting dir %q: %w", dir, err)
	}
	ancestor := dir
	for {
		parent := filepath.Dir(ancestor)
		if parent == ancestor {
			break
		}
		ancestor = parent
		if _, err := os.Lstat(ancestor); err == nil {
			break
		} else if !os.IsNotExist(err) {
			return "", fmt.Errorf("inspecting dir %q: %w", dir, err)
		}
	}
	resolved, err := filepath.EvalSymlinks(ancestor)
	if err != nil {
		return "", fmt.Errorf("resolving dir %q: %w", dir, err)
	}
	info, err := os.Stat(resolved)
	if err != nil {
		return "", fmt.Errorf("inspecting dir %q: %w", dir, err)
	}
	if !info.IsDir() {
		return "", fmt.Errorf("dir %q component %q is not a directory", dir, resolved)
	}
	relative, err := filepath.Rel(ancestor, dir)
	if err != nil {
		return "", fmt.Errorf("resolving dir %q: %w", dir, err)
	}
	return filepath.Join(resolved, relative), nil
}

func commitRootFiles(root *os.Root, staged []stagedFile) error {
	for index, file := range staged {
		if err := root.Rename(
			filepath.FromSlash(file.temp), filepath.FromSlash(file.relative)); err != nil {
			for _, remaining := range staged[index:] {
				_ = root.Remove(filepath.FromSlash(remaining.temp))
			}
			return fmt.Errorf("renaming output %s: %w", file.relative, err)
		}
	}
	return nil
}
