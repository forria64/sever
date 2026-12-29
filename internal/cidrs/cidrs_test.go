package cidrs

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/forria64/sever/internal/signatures"
)

// stubHTTP records the last URL and returns canned responses per URL.
type stubHTTP struct {
	responses map[string][]byte
	errs      map[string]error
	requests  int
}

func (s *stubHTTP) Get(_ context.Context, url string) ([]byte, error) {
	s.requests++
	if err, ok := s.errs[url]; ok {
		return nil, err
	}
	if body, ok := s.responses[url]; ok {
		return body, nil
	}
	return nil, errors.New("no canned response")
}

func plainSource(url string) signatures.CidrSource {
	return signatures.CidrSource{
		Name: "test-plain", URL: url, Format: signatures.FormatPlain,
		RefreshHours: 24,
	}
}

func awsSource(url string) signatures.CidrSource {
	return signatures.CidrSource{
		Name: "test-aws", URL: url, Format: signatures.FormatAWSJSON,
		Filter: "CLOUDFRONT", RefreshHours: 24,
	}
}

func TestParsePlainReadsOneCIDRPerLine(t *testing.T) {
	body := []byte("# comment line\n173.245.48.0/20\n\n2400:cb00::/32\n")
	prefixes, err := parse(plainSource("x"), body)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(prefixes) != 2 {
		t.Fatalf("got %d prefixes, want 2: %v", len(prefixes), prefixes)
	}
	if prefixes[0].String() != "173.245.48.0/20" {
		t.Fatalf("v4: got %q", prefixes[0])
	}
	if prefixes[1].String() != "2400:cb00::/32" {
		t.Fatalf("v6: got %q", prefixes[1])
	}
}

func TestParsePlainRejectsGarbage(t *testing.T) {
	if _, err := parse(plainSource("x"), []byte("not-a-cidr\n")); err == nil {
		t.Fatal("garbage line must fail the parse")
	}
}

func TestParseAWSSelectsFilteredService(t *testing.T) {
	body := []byte(`{
	  "prefixes": [
	    {"ip_prefix": "23.228.249.0/24", "service": "CLOUDFRONT"},
	    {"ip_prefix": "3.5.140.0/22", "service": "EC2"}
	  ],
	  "ipv6_prefixes": [
	    {"ipv6_prefix": "2606:4700::/32", "service": "CLOUDFRONT"},
	    {"ipv6_prefix": "2a05:d014::/32", "service": "EC2"}
	  ]
	}`)
	prefixes, err := parse(awsSource("x"), body)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(prefixes) != 2 {
		t.Fatalf("got %d prefixes, want 2 (CLOUDFRONT only): %v", len(prefixes), prefixes)
	}
	if prefixes[0].String() != "23.228.249.0/24" {
		t.Fatalf("v4: got %q", prefixes[0])
	}
	if prefixes[1].String() != "2606:4700::/32" {
		t.Fatalf("v6: got %q", prefixes[1])
	}
}

func TestParseCapsFeedSize(t *testing.T) {
	body := make([]byte, 0, 4096*20)
	for i := 0; i < maxPrefixesPerSource+1; i++ {
		body = append(body, []byte("173.245.48.0/20\n")...)
	}
	if _, err := parse(plainSource("x"), body); err == nil {
		t.Fatal("feed over the prefix cap must fail")
	}
}

func TestRefreshServesCacheOnFetchFailure(t *testing.T) {
	dir := t.TempDir()
	url := "https://feeds.example/ips"
	http := &stubHTTP{responses: map[string][]byte{url: []byte("173.245.48.0/20\n")}}
	fetcher := &Fetcher{HTTP: http, CacheDir: dir}

	if notes := fetcher.Refresh(context.Background(), []signatures.CidrSource{plainSource(url)}); len(notes) != 0 {
		t.Fatalf("first refresh notes: %v", notes)
	}
	if got := fetcher.Prefixes("test-plain"); len(got) != 1 {
		t.Fatalf("after first refresh: %d prefixes", len(got))
	}

	// Age both the in-memory fetch record and the disk cache past the
	// TTL so the second refresh actually attempts the (now broken)
	// feed - this is the day-later-restart scenario.
	fetcher.mu.Lock()
	fetcher.fetched["test-plain"] = time.Now().Add(-25 * time.Hour)
	fetcher.mu.Unlock()
	stale, readErr := os.ReadFile(filepath.Join(dir, "test-plain.json"))
	if readErr != nil {
		t.Fatalf("reading cache to age: %v", readErr)
	}
	var doc cacheFile
	if err := json.Unmarshal(stale, &doc); err != nil {
		t.Fatalf("unmarshaling cache: %v", err)
	}
	doc.FetchedAt = time.Now().Add(-25 * time.Hour)
	aged, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("marshaling aged cache: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "test-plain.json"), aged, 0o644); err != nil {
		t.Fatalf("writing aged cache: %v", err)
	}

	// The feed breaks; the cache must serve.
	http.errs = map[string]error{url: errors.New("feed down")}
	notes := fetcher.Refresh(context.Background(), []signatures.CidrSource{plainSource(url)})
	if len(notes) != 1 {
		t.Fatalf("expected one fail-soft note, got %v", notes)
	}
	if got := fetcher.Prefixes("test-plain"); len(got) != 1 {
		t.Fatalf("cache must survive a fetch failure: %d prefixes", len(got))
	}
}

func TestRefreshSkipsFreshCache(t *testing.T) {
	dir := t.TempDir()
	url := "https://feeds.example/ips"
	http := &stubHTTP{responses: map[string][]byte{url: []byte("173.245.48.0/20\n")}}
	fetcher := &Fetcher{HTTP: http, CacheDir: dir}

	if notes := fetcher.Refresh(context.Background(), []signatures.CidrSource{plainSource(url)}); len(notes) != 0 {
		t.Fatalf("first refresh notes: %v", notes)
	}
	requestsAfterFirst := http.requests

	// Within the refresh interval: no new request.
	if notes := fetcher.Refresh(context.Background(), []signatures.CidrSource{plainSource(url)}); len(notes) != 0 {
		t.Fatalf("second refresh notes: %v", notes)
	}
	if http.requests != requestsAfterFirst {
		t.Fatalf("fresh cache must skip the fetch: %d -> %d requests", requestsAfterFirst, http.requests)
	}
}

func TestCorruptCacheIsDeletedAndRefetched(t *testing.T) {
	dir := t.TempDir()
	url := "https://feeds.example/ips"
	cachePath := filepath.Join(dir, "test-plain.json")
	if err := os.WriteFile(cachePath, []byte("{not json"), 0o644); err != nil {
		t.Fatalf("writing corrupt cache: %v", err)
	}

	http := &stubHTTP{responses: map[string][]byte{url: []byte("173.245.48.0/20\n")}}
	fetcher := &Fetcher{HTTP: http, CacheDir: dir}
	if notes := fetcher.Refresh(context.Background(), []signatures.CidrSource{plainSource(url)}); len(notes) != 0 {
		t.Fatalf("refresh notes after corrupt cache: %v", notes)
	}
	if got := fetcher.Prefixes("test-plain"); len(got) != 1 {
		t.Fatalf("corrupt cache must be replaced by a good fetch: %d prefixes", len(got))
	}
	if _, err := os.Stat(cachePath); err != nil {
		t.Fatalf("fresh cache must be written back: %v", err)
	}
}

func TestZeroValueFetcherIsUsable(t *testing.T) {
	fetcher := &Fetcher{}
	if notes := fetcher.Refresh(context.Background(), []signatures.CidrSource{plainSource("https://x")}); notes != nil {
		t.Fatalf("zero value must be a no-op, got %v", notes)
	}
	if got := fetcher.Prefixes("anything"); got != nil {
		t.Fatalf("zero value must serve nothing, got %v", got)
	}
}

func TestParsePrefixesAreMasked(t *testing.T) {
	prefixes, err := parse(plainSource("x"), []byte("173.245.48.99/20\n"))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	want := netip.MustParsePrefix("173.245.48.0/20")
	if prefixes[0] != want {
		t.Fatalf("prefix must be masked: got %q want %q", prefixes[0], want)
	}
}

func TestRefreshSweepsStaleTempFiles(t *testing.T) {
	dir := t.TempDir()
	fetcher := &Fetcher{CacheDir: dir}
	if err := fetcher.writeCache("test-plain", []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}); err != nil {
		t.Fatalf("writeCache: %v", err)
	}
	stale := filepath.Join(dir, ".cidr-stale.tmp")
	fresh := filepath.Join(dir, ".cidr-fresh.tmp")
	for _, path := range []string{stale, fresh} {
		if err := os.WriteFile(path, []byte("debris"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	old := time.Now().Add(-2 * staleCacheTempAge)
	if err := os.Chtimes(stale, old, old); err != nil {
		t.Fatal(err)
	}
	fetcher.HTTP = &stubHTTP{}
	if notes := fetcher.Refresh(context.Background(), []signatures.CidrSource{plainSource("https://x")}); len(notes) != 0 {
		t.Fatalf("refresh notes: %v", notes)
	}
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Fatalf("stale temp file survived refresh: %v", err)
	}
	if _, err := os.Stat(fresh); err != nil {
		t.Fatalf("fresh temp file was swept: %v", err)
	}
}

// gatedHTTP blocks fetch calls for one URL until release closes.
type gatedHTTP struct {
	blockURL string
	started  chan struct{}
	release  chan struct{}
}

func (g *gatedHTTP) Get(ctx context.Context, url string) ([]byte, error) {
	if url == g.blockURL {
		select {
		case g.started <- struct{}{}:
		default:
		}
		select {
		case <-g.release:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return []byte("192.0.2.0/24\n"), nil
}

func namedSource(name, url string) signatures.CidrSource {
	return signatures.CidrSource{
		Name: name, URL: url, Format: signatures.FormatPlain, RefreshHours: 0,
	}
}

func TestRefreshDoesNotSerializeUnrelatedSources(t *testing.T) {
	http := &gatedHTTP{
		blockURL: "https://a.example/ips",
		started:  make(chan struct{}, 1),
		release:  make(chan struct{}),
	}
	fetcher := &Fetcher{HTTP: http, CacheDir: t.TempDir()}
	aDone := make(chan []string, 1)
	go func() {
		aDone <- fetcher.Refresh(context.Background(), []signatures.CidrSource{
			namedSource("a", "https://a.example/ips"),
		})
	}()
	<-http.started

	bDone := make(chan []string, 1)
	go func() {
		bDone <- fetcher.Refresh(context.Background(), []signatures.CidrSource{
			namedSource("b", "https://b.example/ips"),
		})
	}()
	select {
	case notes := <-bDone:
		if len(notes) != 0 {
			t.Fatalf("unrelated source refresh notes: %v", notes)
		}
	case <-time.After(2 * time.Second):
		close(http.release)
		t.Fatal("unrelated source refresh blocked behind another source")
	}
	close(http.release)
	if notes := <-aDone; len(notes) != 0 {
		t.Fatalf("blocked source refresh notes: %v", notes)
	}
}

func TestRefreshWaiterHonorsContextCancellation(t *testing.T) {
	http := &gatedHTTP{
		blockURL: "https://a.example/ips",
		started:  make(chan struct{}, 1),
		release:  make(chan struct{}),
	}
	fetcher := &Fetcher{HTTP: http, CacheDir: t.TempDir()}
	source := namedSource("a", "https://a.example/ips")
	done := make(chan []string, 1)
	go func() {
		done <- fetcher.Refresh(context.Background(), []signatures.CidrSource{source})
	}()
	<-http.started

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	waiter := make(chan []string, 1)
	go func() {
		waiter <- fetcher.Refresh(ctx, []signatures.CidrSource{source})
	}()
	select {
	case notes := <-waiter:
		if len(notes) != 0 {
			t.Fatalf("canceled waiter notes: %v", notes)
		}
	case <-time.After(2 * time.Second):
		close(http.release)
		t.Fatal("canceled waiter stayed blocked on the source lock")
	}
	close(http.release)
	if notes := <-done; len(notes) != 0 {
		t.Fatalf("first refresh notes: %v", notes)
	}
}

func TestCacheTimestampHonored(t *testing.T) {
	dir := t.TempDir()
	url := "https://feeds.example/ips"
	http := &stubHTTP{responses: map[string][]byte{url: []byte("173.245.48.0/20\n")}}
	fetcher := &Fetcher{HTTP: http, CacheDir: dir}

	if notes := fetcher.Refresh(context.Background(), []signatures.CidrSource{plainSource(url)}); len(notes) != 0 {
		t.Fatalf("first refresh notes: %v", notes)
	}
	// A fresh Fetcher instance over the same cache dir serves from
	// disk without a fetch - the restart path.
	restarted := &Fetcher{HTTP: http, CacheDir: dir}
	if notes := restarted.Refresh(context.Background(), []signatures.CidrSource{plainSource(url)}); len(notes) != 0 {
		t.Fatalf("restarted refresh notes: %v", notes)
	}
	if got := restarted.Prefixes("test-plain"); len(got) != 1 {
		t.Fatalf("disk cache must survive restart: %d prefixes", len(got))
	}
}
