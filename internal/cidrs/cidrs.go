// Package cidrs fetches and serves dynamic provider CIDR feeds defined
// by the signatures [[cidr_source]] tables. Every source is proxy-class
// edge space: Cloudflare, AWS CloudFront, Fastly. VPS and general
// cloud-compute ranges never appear here - a dynamic feed labels edge
// networks, and misclassifying customer scope is the one failure this
// package must never commit.
//
// Freshness contract: a source with refresh_hours > 0 is fetched at
// most once per that interval; refresh_hours = 0 fetches every run.
// Parsed prefixes are cached on disk as JSON with a fetched-at
// timestamp, and a failed fetch serves the last-good cache fail-soft.
// There are no embedded fallback ranges: a source with neither cache
// nor successful fetch contributes nothing until its first success.
package cidrs

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/forria64/sever/internal/signatures"
)

// maxPrefixesPerSource bounds memory against a hostile or broken feed.
const maxPrefixesPerSource = 4096

// fetchTimeout bounds one feed download.
const fetchTimeout = 30 * time.Second

// cacheFile is the on-disk cache document for one source.
type cacheFile struct {
	FetchedAt time.Time   `json:"fetched_at"`
	Prefixes  []cidrEntry `json:"prefixes"`
}

// cidrEntry is one parsed CIDR with its source identity.
type cidrEntry struct {
	Prefix string `json:"prefix"`
}

// PrefixSet is the merged result the gate consumes: prefixes with the
// source name they came from, for signal strings. The loaded prefixes
// live on the fetcher (Prefixes below), keyed per source.
// Downloader is the feed download seam: one GET returning the body
// bytes, with non-200 responses already turned into errors by the
// adapter.
type Downloader interface {
	Get(ctx context.Context, url string) ([]byte, error)
}

// ClientFunc adapts a plain function to Downloader; cmd/sever wires it
// to the shared fetch client.
type ClientFunc func(ctx context.Context, url string) ([]byte, error)

// Get implements Downloader.
func (fn ClientFunc) Get(ctx context.Context, url string) ([]byte, error) {
	return fn(ctx, url)
}

// Fetcher serves the dynamic prefix sets for all configured sources.
// The zero value is usable: Refresh is a no-op and Prefixes returns
// nothing.
type Fetcher struct {
	// HTTP performs the feed downloads.
	HTTP Downloader
	// CacheDir holds one JSON cache file per source. Empty disables
	// the disk cache (last-good degradation then unavailable; a
	// source fetches or contributes nothing).
	CacheDir string

	mu          sync.Mutex
	loaded      map[string][]netip.Prefix
	fetched     map[string]time.Time
	sourceLocks map[string]chan struct{}
}

// Refresh fetches every source whose cache is older than its refresh
// interval. Failures are per-source and fail-soft: a broken feed logs
// through the returned notes and never blocks the others. Different
// sources refresh concurrently; concurrent refreshes of the same source
// serialize, and a waiter aborts when its context ends. Stale
// temp-file debris from crashed cache writes is swept first.
func (f *Fetcher) Refresh(ctx context.Context, sources []signatures.CidrSource) []string {
	if f.HTTP == nil {
		return nil
	}
	f.mu.Lock()
	if f.loaded == nil {
		f.loaded = map[string][]netip.Prefix{}
		f.fetched = map[string]time.Time{}
	}
	if f.sourceLocks == nil {
		f.sourceLocks = map[string]chan struct{}{}
	}
	f.mu.Unlock()
	if f.CacheDir != "" {
		sweepStaleCacheTemps(f.CacheDir)
	}

	notes := make([]string, len(sources))
	var wg sync.WaitGroup
	for i, source := range sources {
		wg.Add(1)
		go func(index int, item signatures.CidrSource) {
			defer wg.Done()
			if ctx.Err() != nil {
				return
			}
			notes[index] = f.refreshOne(ctx, item)
		}(i, source)
	}
	wg.Wait()
	out := make([]string, 0, len(sources))
	for _, note := range notes {
		if note != "" {
			out = append(out, note)
		}
	}
	return out
}

func (f *Fetcher) refreshOne(ctx context.Context, source signatures.CidrSource) string {
	lock := f.sourceLock(source.Name)
	select {
	case lock <- struct{}{}:
		defer func() { <-lock }()
	case <-ctx.Done():
		return ""
	}
	f.mu.Lock()
	lastFetch, hasFetch := f.fetched[source.Name]
	f.mu.Unlock()
	if hasFetch && source.RefreshHours > 0 &&
		time.Since(lastFetch) < time.Duration(source.RefreshHours*float64(time.Hour)) {
		return ""
	}

	cached, cacheTime, cacheErr := f.readCache(source.Name)
	if cacheErr == nil && source.RefreshHours > 0 &&
		time.Since(cacheTime) < time.Duration(source.RefreshHours*float64(time.Hour)) {
		f.mu.Lock()
		f.loaded[source.Name] = cached
		f.fetched[source.Name] = cacheTime
		f.mu.Unlock()
		return ""
	}

	fetchCtx, cancel := context.WithTimeout(ctx, fetchTimeout)
	defer cancel()
	body, err := f.HTTP.Get(fetchCtx, source.URL)
	if err != nil {
		if cacheErr == nil {
			f.mu.Lock()
			f.loaded[source.Name] = cached
			f.fetched[source.Name] = cacheTime
			f.mu.Unlock()
			return fmt.Sprintf("cidr source %s: fetch failed, serving cache: %v", source.Name, err)
		}
		return fmt.Sprintf("cidr source %s: fetch failed, no cache: %v", source.Name, err)
	}

	prefixes, err := parse(source, body)
	if err != nil {
		if cacheErr == nil {
			f.mu.Lock()
			f.loaded[source.Name] = cached
			f.fetched[source.Name] = cacheTime
			f.mu.Unlock()
			return fmt.Sprintf("cidr source %s: parse failed, serving cache: %v", source.Name, err)
		}
		return fmt.Sprintf("cidr source %s: parse failed, no cache: %v", source.Name, err)
	}

	f.mu.Lock()
	f.loaded[source.Name] = prefixes
	f.fetched[source.Name] = time.Now()
	f.mu.Unlock()
	if cacheErr := f.writeCache(source.Name, prefixes); cacheErr != nil {
		return fmt.Sprintf("cidr source %s: cache write failed: %v", source.Name, cacheErr)
	}
	return ""
}

// Prefixes returns a copy of the parsed prefixes for one source; empty
// when the source has never loaded. The copy keeps callers from
// mutating the cached slice in place.
func (f *Fetcher) Prefixes(sourceName string) []netip.Prefix {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.loaded[sourceName])
}

func (f *Fetcher) sourceLock(name string) chan struct{} {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.sourceLocks == nil {
		f.sourceLocks = map[string]chan struct{}{}
	}
	lock := f.sourceLocks[name]
	if lock == nil {
		lock = make(chan struct{}, 1)
		f.sourceLocks[name] = lock
	}
	return lock
}

// staleCacheTempAge bounds how long a crashed atomic cache write's temp
// file may linger before a later Refresh sweeps it.
const staleCacheTempAge = time.Hour

// sweepStaleCacheTemps removes old ".cidr-*.tmp" debris left by a
// crashed cache write without touching an in-flight temp file.
func sweepStaleCacheTemps(dir string) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	cutoff := time.Now().Add(-staleCacheTempAge)
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasPrefix(entry.Name(), ".cidr-") ||
			!strings.HasSuffix(entry.Name(), ".tmp") {
			continue
		}
		info, err := entry.Info()
		if err != nil || info.ModTime().After(cutoff) {
			continue
		}
		_ = os.Remove(filepath.Join(dir, entry.Name()))
	}
}

func (f *Fetcher) cachePath(name string) string {
	return filepath.Join(f.CacheDir, name+".json")
}

func (f *Fetcher) readCache(name string) ([]netip.Prefix, time.Time, error) {
	if f.CacheDir == "" {
		return nil, time.Time{}, fmt.Errorf("cache disabled")
	}
	raw, err := os.ReadFile(f.cachePath(name))
	if err != nil {
		return nil, time.Time{}, err
	}
	var doc cacheFile
	if err := json.Unmarshal(raw, &doc); err != nil {
		// A corrupt cache is deleted and refetched, never trusted.
		_ = os.Remove(f.cachePath(name))
		return nil, time.Time{}, err
	}
	prefixes := make([]netip.Prefix, 0, len(doc.Prefixes))
	for _, entry := range doc.Prefixes {
		prefix, err := netip.ParsePrefix(entry.Prefix)
		if err != nil {
			_ = os.Remove(f.cachePath(name))
			return nil, time.Time{}, fmt.Errorf("corrupt cache prefix %q: %w", entry.Prefix, err)
		}
		prefixes = append(prefixes, prefix.Masked())
	}
	return prefixes, doc.FetchedAt, nil
}

func (f *Fetcher) writeCache(name string, prefixes []netip.Prefix) error {
	if f.CacheDir == "" {
		return nil
	}
	if err := os.MkdirAll(f.CacheDir, 0o750); err != nil {
		return err
	}
	doc := cacheFile{FetchedAt: time.Now().UTC(), Prefixes: make([]cidrEntry, 0, len(prefixes))}
	for _, prefix := range prefixes {
		doc.Prefixes = append(doc.Prefixes, cidrEntry{Prefix: prefix.String()})
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		return err
	}
	// Atomic write: unique temp file plus sync and rename, so a crash
	// never leaves a half-written cache that readCache would distrust.
	tmpFile, err := os.CreateTemp(f.CacheDir, ".cidr-*.tmp")
	if err != nil {
		return err
	}
	tmp := tmpFile.Name()
	fail := func(cause error) error {
		_ = tmpFile.Close()
		_ = os.Remove(tmp)
		return cause
	}
	if _, err := tmpFile.Write(raw); err != nil {
		return fail(err)
	}
	if err := tmpFile.Sync(); err != nil {
		return fail(err)
	}
	if err := tmpFile.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, f.cachePath(name)); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// parse decodes one feed body per its format. Count-capped and
// prefix-validated: a feed claiming 100k prefixes is broken, not big.
func parse(source signatures.CidrSource, body []byte) ([]netip.Prefix, error) {
	switch source.Format {
	case signatures.FormatPlain:
		return parsePlain(body)
	case signatures.FormatAWSJSON:
		return parseAWS(body, source.Filter)
	case signatures.FormatFastlyJSON:
		return parseFastly(body)
	default:
		return nil, fmt.Errorf("unknown format %q", source.Format)
	}
}

// fastlyList is the shape of api.fastly.com/public-ip-list.
type fastlyList struct {
	Addresses     []string `json:"addresses"`
	IPv6Addresses []string `json:"ipv6_addresses"`
}

func parseFastly(body []byte) ([]netip.Prefix, error) {
	var doc fastlyList
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, err
	}
	var prefixes []netip.Prefix
	for _, raw := range append(doc.Addresses, doc.IPv6Addresses...) {
		prefix, err := netip.ParsePrefix(raw)
		if err != nil {
			return nil, fmt.Errorf("parsing %q: %w", raw, err)
		}
		prefixes = append(prefixes, prefix.Masked())
		if len(prefixes) > maxPrefixesPerSource {
			return nil, fmt.Errorf("feed exceeds %d prefixes", maxPrefixesPerSource)
		}
	}
	return prefixes, nil
}

func parsePlain(body []byte) ([]netip.Prefix, error) {
	var prefixes []netip.Prefix
	for _, line := range strings.Split(string(body), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		prefix, err := netip.ParsePrefix(line)
		if err != nil {
			return nil, fmt.Errorf("parsing %q: %w", line, err)
		}
		prefixes = append(prefixes, prefix.Masked())
		if len(prefixes) > maxPrefixesPerSource {
			return nil, fmt.Errorf("feed exceeds %d prefixes", maxPrefixesPerSource)
		}
	}
	return prefixes, nil
}

// awsRanges is the slice of ip-ranges.json this package consumes.
type awsRanges struct {
	Prefixes []struct {
		IPPrefix string `json:"ip_prefix"`
		Service  string `json:"service"`
	} `json:"prefixes"`
	IPv6Prefixes []struct {
		IPv6Prefix string `json:"ipv6_prefix"`
		Service    string `json:"service"`
	} `json:"ipv6_prefixes"`
}

func parseAWS(body []byte, service string) ([]netip.Prefix, error) {
	var doc awsRanges
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, err
	}
	var prefixes []netip.Prefix
	for _, entry := range doc.Prefixes {
		if service != "" && entry.Service != service {
			continue
		}
		prefix, err := netip.ParsePrefix(entry.IPPrefix)
		if err != nil {
			return nil, fmt.Errorf("parsing %q: %w", entry.IPPrefix, err)
		}
		prefixes = append(prefixes, prefix.Masked())
		if len(prefixes) > maxPrefixesPerSource {
			return nil, fmt.Errorf("feed exceeds %d prefixes", maxPrefixesPerSource)
		}
	}
	for _, entry := range doc.IPv6Prefixes {
		if service != "" && entry.Service != service {
			continue
		}
		prefix, err := netip.ParsePrefix(entry.IPv6Prefix)
		if err != nil {
			return nil, fmt.Errorf("parsing %q: %w", entry.IPv6Prefix, err)
		}
		prefixes = append(prefixes, prefix.Masked())
		if len(prefixes) > maxPrefixesPerSource {
			return nil, fmt.Errorf("feed exceeds %d prefixes", maxPrefixesPerSource)
		}
	}
	return prefixes, nil
}
