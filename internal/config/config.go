// Package config loads the sever TOML configuration with strict key
// checking and validates every value before the process touches the
// network.
//
// Loading is layered: the binary-owned default.toml decodes first, then
// every operator *.toml directly under the config directory decodes on
// top in lexicographic order, so a key the operator removed keeps its
// base value and a key set by a later operator file wins. Any key a
// file carries that the struct does not know fails startup and names
// the offending key and section.
package config

import (
	_ "embed"
	"errors"
	"fmt"
	"math"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/BurntSushi/toml"
)

// dnsUpstreamNamePattern accepts the host part of a resolver address:
// letters, digits, dots, and hyphens, at least one letter present so a
// bare string of punctuation fails.
var dnsUpstreamNamePattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$`)

//go:embed default_config.toml
var defaultConfigTOML string

// ScanType selects the nmap scan mode for lane C.
type ScanType string

const (
	ScanAuto    ScanType = "auto"
	ScanSyn     ScanType = "syn"
	ScanConnect ScanType = "connect"
)

// JobsConfig bounds background runs.
type JobsConfig struct {
	MaxConcurrentJobs int `toml:"max_concurrent_jobs"`
}

// ScoutConfig bounds the passive enumeration stage.
type ScoutConfig struct {
	MaxResolutionQueries   int     `toml:"max_resolution_queries"`
	EnumTimeoutSeconds     int     `toml:"enum_timeout_seconds"`
	ArchiveTimeoutSeconds  int     `toml:"archive_timeout_seconds"`
	ArchiveWorkers         int     `toml:"archive_workers"`
	ResolutionWorkers      int     `toml:"resolution_workers"`
	DNSQueryTimeoutSeconds float64 `toml:"dns_query_timeout_seconds"`
	ArchiveURLCap          int     `toml:"archive_url_cap"`
	TakeoverMaxSubdomains  int     `toml:"takeover_max_subdomains"`
	TakeoverMaxCandidates  int     `toml:"takeover_max_candidates"`
	// Dorks holds the site: dork templates the search-engine sources
	// run. The {domain} token is replaced with the target. An empty
	// list disables every dork source.
	Dorks []string `toml:"dorks"`
	// DorkEngines names the dork engines that run; the registered set
	// is duckduckgo, bing, mojeek, and yandex. An empty list runs all
	// registered engines.
	DorkEngines        []string `toml:"dork_engines"`
	DorkTimeoutSeconds int      `toml:"dork_timeout_seconds"`
	DDGPaceSeconds     float64  `toml:"ddg_pace_seconds"`
	BingPaceSeconds    float64  `toml:"bing_pace_seconds"`
	MojeekPaceSeconds  float64  `toml:"mojeek_pace_seconds"`
	YandexPaceSeconds  float64  `toml:"yandex_pace_seconds"`
	DorkMaxPages       int      `toml:"dork_max_pages"`
	MaxDorkRequests    int      `toml:"max_dork_requests"`
	// ScopeSeedResolution seeds exact in-scope hostnames into the
	// subdomain table so the IP stage resolves them.
	ScopeSeedResolution bool `toml:"scope_seed_resolution"`
}

// DNSConfig selects the resolver upstream.
type DNSConfig struct {
	Upstream string `toml:"upstream"`
}

// InternetDBConfig paces Shodan InternetDB lookups.
type InternetDBConfig struct {
	RequestsPerSecond float64 `toml:"requests_per_second"`
	BackoffSeconds    float64 `toml:"backoff_seconds"`
}

// IPConfig bounds attribution and expansion.
type IPConfig struct {
	MaxUniqueIPs           int     `toml:"max_unique_ips"`
	MaxReverseQueries      int     `toml:"max_reverse_queries"`
	ResolveWorkers         int     `toml:"resolve_workers"`
	RipestatPaceSeconds    float64 `toml:"ripestat_pace_seconds"`
	RipestatTimeoutSeconds float64 `toml:"ripestat_timeout_seconds"`
	// SweepDeadlineSeconds caps one reverse sweep's wall clock time.
	SweepDeadlineSeconds float64 `toml:"sweep_deadline_seconds"`
}

// SurfaceConfig bounds the active crawl, mining, and pulse lanes.
type SurfaceConfig struct {
	CrawlMaxDepth             int     `toml:"crawl_max_depth"`
	MaxPagesPerHost           int     `toml:"max_pages_per_host"`
	MaxLinksPerPage           int     `toml:"max_links_per_page"`
	MaxBundlesPerHost         int     `toml:"max_bundles_per_host"`
	MaxChunksPerBundle        int     `toml:"max_chunks_per_bundle"`
	MaxEndpointsPerSource     int     `toml:"max_endpoints_per_source"`
	MaxSecretsPerSource       int     `toml:"max_secrets_per_source"`
	MaxSitemapsPerHost        int     `toml:"max_sitemaps_per_host"`
	MaxFormsPerPage           int     `toml:"max_forms_per_page"`
	MaxCustomFields           int     `toml:"max_custom_fields"`
	MaxCustomFieldMatches     int     `toml:"max_custom_field_matches"`
	MaxAssetVersionsPerSource int     `toml:"max_asset_versions_per_source"`
	MaxMapFetchesPerRun       int     `toml:"max_map_fetches_per_run"`
	MaxTechLabelsPerPage      int     `toml:"max_tech_labels_per_page"`
	CrawlLanes                int     `toml:"crawl_lanes"`
	MaxConcurrentPerIP        int     `toml:"max_concurrent_per_ip"`
	TarpitThreshold           int     `toml:"tarpit_threshold"`
	TarpitCooldownSeconds     float64 `toml:"tarpit_cooldown_seconds"`
	CrawlRetryPass            bool    `toml:"crawl_retry_pass"`
	CrawlJitter               float64 `toml:"crawl_jitter"`
	PulseJitter               float64 `toml:"pulse_jitter"`
	PulseURLsCap              int     `toml:"pulse_urls_cap"`
	MaxRequestsPerSecond      float64 `toml:"max_requests_per_second"`
	Burst                     int     `toml:"burst"`
	PulseRequestsPerSecond    float64 `toml:"pulse_requests_per_second"`
	PulseMaxWorkers           int     `toml:"pulse_max_workers"`
	PulseUnknownHosts         bool    `toml:"pulse_unknown_hosts"`
	PulseHostCap              int     `toml:"pulse_host_cap"`
	MaxHeadersPerPage         int     `toml:"max_headers_per_page"`
	MaxHeaderValueBytes       int     `toml:"max_header_value_bytes"`
	MaxCookiesPerPage         int     `toml:"max_cookies_per_page"`
	MaxParamsPerSource        int     `toml:"max_params_per_source"`
	MaxIDShapesPerSource      int     `toml:"max_id_shapes_per_source"`
	MaxAuthHeadersPerSource   int     `toml:"max_auth_headers_per_source"`
	MaxHostTagPathsPerHost    int     `toml:"max_host_tag_paths_per_host"`
	SpecProbeEnabled          bool    `toml:"spec_probe_enabled"`
	SpecProbeMaxHosts         int     `toml:"spec_probe_max_hosts"`
	SpecProbePathsPerHost     int     `toml:"spec_probe_paths_per_host"`
	SpecBodyMaxBytes          int64   `toml:"spec_body_max_bytes"`
	MaxSpecRoutes             int     `toml:"max_spec_routes"`
	MaxSpecParamsPerRoute     int     `toml:"max_spec_params_per_route"`
	MaxSinksPerSource         int     `toml:"max_sinks_per_source"`
	MaxSinkSnippetBytes       int     `toml:"max_sink_snippet_bytes"`
}

// FetchConfig bounds single HTTP requests.
type FetchConfig struct {
	TimeoutSeconds        float64 `toml:"timeout_seconds"`
	MaxRedirectHops       int     `toml:"max_redirect_hops"`
	MaxBodyBytes          int64   `toml:"max_body_bytes"`
	BundleBodyMaxBytes    int64   `toml:"bundle_body_max_bytes"`
	SourceMapBodyMaxBytes int64   `toml:"source_map_body_max_bytes"`
	DefaultViewLimit      int     `toml:"default_view_limit"`
	DefaultLogTail        int     `toml:"default_log_tail"`
}

// GateConfig holds the policy layer and attribution retry behavior.
type GateConfig struct {
	ForceActive                    []string `toml:"force_active"`
	ForceInactive                  []string `toml:"force_inactive"`
	AttributionRetryCount          int      `toml:"attribution_retry_count"`
	AttributionRetryBackoffSeconds float64  `toml:"attribution_retry_backoff_seconds"`
	// DynamicCIDRs enables the [[cidr_source]] feeds (proxy edge
	// ranges fetched at run start, cached on disk). A source with
	// refresh_hours = 0 fetches every run; others cache for their
	// interval with last-good degradation.
	DynamicCIDRs bool `toml:"dynamic_cidrs"`
	// HostingASNOrgs labels hosts whose Cymru ASN org name contains
	// one of these substrings (case-insensitive) as third-party
	// hosting context. Labels only: the class and action never change.
	HostingASNOrgs []string `toml:"hosting_asn_orgs"`
}

// CVEConfig paces and caps the CVE pass.
type CVEConfig struct {
	NVDPaceSeconds     float64 `toml:"nvd_pace_seconds"`
	MaxProductsPerPass int     `toml:"max_products_per_pass"`
	ResultCap          int     `toml:"result_cap"`
	EPSSBatchSize      int     `toml:"epss_batch_size"`
	// MemoTTLHours bounds how long a memoized CVE pass result is
	// trusted; older entries re-query so advisories published after
	// the first lookup are not missed forever.
	MemoTTLHours int `toml:"memo_ttl_hours"`
}

// LogsConfig bounds run retention.
type LogsConfig struct {
	KeepRuns        int `toml:"keep_runs"`
	MaxEventsPerRun int `toml:"max_events_per_run"`
}

// StorageConfig caps section reads and stored blob size.
type StorageConfig struct {
	MaxSectionRecords     int   `toml:"max_section_records"`
	MaxBlobBytesPerTarget int64 `toml:"max_blob_bytes_per_target"`
}

// NmapConfig controls the optional lane C.
type NmapConfig struct {
	Enabled        bool     `toml:"enabled"`
	BinaryPath     string   `toml:"binary_path"`
	ExtraPorts     []int    `toml:"extra_ports"`
	TimeoutSeconds float64  `toml:"timeout_seconds"`
	MaxIPsPerRun   int      `toml:"max_ips_per_run"`
	ScanType       ScanType `toml:"scan_type"`
}

// CatchallConfig paces and bounds the content catch-all baseline
// stage.
type CatchallConfig struct {
	Probes               int     `toml:"probes"`
	MaxWorkers           int     `toml:"max_workers"`
	MaxRequestsPerSecond float64 `toml:"max_requests_per_second"`
	Burst                int     `toml:"burst"`
}

// EnumConfig bounds the wordlist path enumeration stage: baseline-
// calibrated differential probing of the signature-listed path
// candidates against crawlable in-scope hosts.
type EnumConfig struct {
	Enabled              bool    `toml:"enabled"`
	MaxHosts             int     `toml:"max_hosts"`
	MaxRequests          int     `toml:"max_requests"`
	BaselineProbes       int     `toml:"baseline_probes"`
	MaxBodyBytes         int64   `toml:"max_body_bytes"`
	MaxRequestsPerSecond float64 `toml:"max_requests_per_second"`
	Burst                int     `toml:"burst"`
	Jitter               float64 `toml:"jitter"`
}

// RenderConfig controls the optional headless render lane: crawled
// pages are re-rendered in a locally installed browser through
// playwright-go, with browser HTTP traffic gated to the rendered host
// and serviced by the fetch client. On by default, nmap-style: a
// missing playwright driver or browser binary makes the lane skip
// loudly, never fail the run.
type RenderConfig struct {
	Enabled              bool    `toml:"enabled"`
	DriverPath           string  `toml:"driver_path"`
	BrowserPath          string  `toml:"browser_path"`
	TimeoutSeconds       float64 `toml:"timeout_seconds"`
	MaxRendersPerHost    int     `toml:"max_renders_per_host"`
	MaxConcurrent        int     `toml:"max_concurrent"`
	MaxRequestsPerRender int     `toml:"max_requests_per_render"`
	BodyBytesCap         int64   `toml:"body_bytes_cap"`
}

// HeaderConfig is one identity header: a name and value pair attached
// to in-scope test traffic.
type HeaderConfig struct {
	Name  string `toml:"name"`
	Value string `toml:"value"`
}

// IdentityConfig carries the operator-configured identity headers.
type IdentityConfig struct {
	Headers []HeaderConfig `toml:"headers"`
}

// Rate ceilings (hardcoded law).
const (
	maxRateCeiling  = 50.0
	maxBurstCeiling = 20
	// maxConcurrentPerIPCeiling bounds the per-IP crawl concurrency:
	// higher values defeat the shared-hosting pacing this key exists for.
	maxConcurrentPerIPCeiling = 8

	maxRenderTimeoutSeconds       = 600.0
	maxRenderConcurrent           = 16
	maxRenderRequestsPerRender    = 500
	maxRenderBodyBytesCap   int64 = 64 << 20
)

// Config is the full configuration. Treat it as read-only after Load
// returns; stages share one instance for the process lifetime.
type Config struct {
	Jobs       JobsConfig       `toml:"jobs"`
	Scout      ScoutConfig      `toml:"scout"`
	DNS        DNSConfig        `toml:"dns"`
	InternetDB InternetDBConfig `toml:"internetdb"`
	IP         IPConfig         `toml:"ip"`
	Surface    SurfaceConfig    `toml:"surface"`
	Fetch      FetchConfig      `toml:"fetch"`
	Gate       GateConfig       `toml:"gate"`
	Catchall   CatchallConfig   `toml:"catchall"`
	Enum       EnumConfig       `toml:"enum"`
	CVE        CVEConfig        `toml:"cve"`
	Logs       LogsConfig       `toml:"logs"`
	Storage    StorageConfig    `toml:"storage"`
	Nmap       NmapConfig       `toml:"nmap"`
	Render     RenderConfig     `toml:"render"`
	Identity   IdentityConfig   `toml:"identity"`
}

// LoadDefault decodes the embedded template alone; the server layer's
// test harness uses it to build a fully-default config without touching
// the filesystem.
func LoadDefault() (*Config, error) {
	cfg := &Config{}
	if err := toml.Unmarshal([]byte(defaultConfigTOML), cfg); err != nil {
		return nil, fmt.Errorf("decoding embedded defaults: %w", err)
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// Load reads the config tree layered over the embedded defaults and
// validates the result. The binary-owned default.toml must exist under
// dir; first-run seeding creates it before Load runs. Every operator
// *.toml directly under dir decodes on top in lexicographic order,
// later files winning field-level replacement, and nested directories
// are ignored. An empty dir fails loudly.
func Load(dir string) (*Config, error) {
	if dir == "" {
		return nil, errors.New("config dir is empty; set SEVER_CONFIG or allow first-run seeding")
	}

	cfg := &Config{}
	if err := toml.Unmarshal([]byte(defaultConfigTOML), cfg); err != nil {
		return nil, fmt.Errorf("decoding embedded defaults: %w", err)
	}

	defaultPath := filepath.Join(dir, "default.toml")
	if _, err := os.Stat(defaultPath); err != nil {
		return nil, fmt.Errorf("reading %s: %w", defaultPath, err)
	}
	files, err := operatorFiles(dir)
	if err != nil {
		return nil, err
	}
	paths := append([]string{defaultPath}, files...)
	for _, path := range paths {
		metadata, err := toml.DecodeFile(path, cfg)
		if err != nil {
			return nil, fmt.Errorf("reading %s: %w", path, err)
		}
		if err := strictCheck(metadata); err != nil {
			return nil, err
		}
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// operatorFiles lists the operator *.toml files directly under dir in
// lexicographic order, excluding the binary-owned default.toml. Nested
// directories are ignored.
func operatorFiles(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", dir, err)
	}
	var files []string
	for _, entry := range entries {
		if entry.IsDir() || entry.Name() == "default.toml" {
			continue
		}
		if filepath.Ext(entry.Name()) != ".toml" {
			continue
		}
		files = append(files, filepath.Join(dir, entry.Name()))
	}
	return files, nil
}

func strictCheck(metadata toml.MetaData) error {
	undecoded := metadata.Undecoded()
	if len(undecoded) == 0 {
		return nil
	}
	keys := make([]string, 0, len(undecoded))
	for _, key := range undecoded {
		keys = append(keys, strings.Join(key, "."))
	}
	return fmt.Errorf("unknown config keys: %s", strings.Join(keys, ", "))
}

// Validate rejects values that would make stages misbehave: zero or
// negative limits, and rate settings past the hardcoded ceilings.
func (c *Config) Validate() error {
	var errs []error

	positiveInt := func(section, key string, value int) {
		if value <= 0 {
			errs = append(errs, fmt.Errorf("%s.%s must be positive, got %d", section, key, value))
		}
	}
	nonNegativeInt := func(section, key string, value int) {
		if value < 0 {
			errs = append(errs, fmt.Errorf("%s.%s must not be negative, got %d", section, key, value))
		}
	}
	positiveFloat := func(section, key string, value float64) {
		if value <= 0 || math.IsNaN(value) || math.IsInf(value, 0) {
			errs = append(errs, fmt.Errorf("%s.%s must be positive and finite, got %v", section, key, value))
		}
	}
	nonNegativeFloat := func(section, key string, value float64) {
		if value < 0 || math.IsNaN(value) || math.IsInf(value, 0) {
			errs = append(errs, fmt.Errorf("%s.%s must not be negative or infinite, got %v", section, key, value))
		}
	}

	positiveInt("jobs", "max_concurrent_jobs", c.Jobs.MaxConcurrentJobs)

	positiveInt("scout", "max_resolution_queries", c.Scout.MaxResolutionQueries)
	positiveInt("scout", "enum_timeout_seconds", c.Scout.EnumTimeoutSeconds)
	positiveInt("scout", "archive_timeout_seconds", c.Scout.ArchiveTimeoutSeconds)
	positiveInt("scout", "archive_workers", c.Scout.ArchiveWorkers)
	positiveInt("scout", "resolution_workers", c.Scout.ResolutionWorkers)
	positiveFloat("scout", "dns_query_timeout_seconds", c.Scout.DNSQueryTimeoutSeconds)
	nonNegativeInt("scout", "archive_url_cap", c.Scout.ArchiveURLCap)
	positiveInt("scout", "takeover_max_subdomains", c.Scout.TakeoverMaxSubdomains)
	positiveInt("scout", "takeover_max_candidates", c.Scout.TakeoverMaxCandidates)
	positiveInt("scout", "dork_timeout_seconds", c.Scout.DorkTimeoutSeconds)
	positiveFloat("scout", "ddg_pace_seconds", c.Scout.DDGPaceSeconds)
	positiveFloat("scout", "bing_pace_seconds", c.Scout.BingPaceSeconds)
	positiveFloat("scout", "mojeek_pace_seconds", c.Scout.MojeekPaceSeconds)
	positiveFloat("scout", "yandex_pace_seconds", c.Scout.YandexPaceSeconds)
	positiveInt("scout", "dork_max_pages", c.Scout.DorkMaxPages)
	positiveInt("scout", "max_dork_requests", c.Scout.MaxDorkRequests)
	for i, dork := range c.Scout.Dorks {
		// The literal mirrors scout's dorkDomainToken; config imports
		// nothing internal, so the token cannot be shared.
		if !strings.Contains(dork, "{domain}") {
			errs = append(errs, fmt.Errorf(
				"scout.dorks[%d] must contain the {domain} token, got %q", i, dork))
		}
	}
	for i, engine := range c.Scout.DorkEngines {
		// The set mirrors scout's registered engines; config imports
		// nothing internal, so the names cannot be shared.
		switch engine {
		case "duckduckgo", "bing", "mojeek", "yandex":
		default:
			errs = append(errs, fmt.Errorf(
				"scout.dork_engines[%d] is not a registered dork engine (duckduckgo, bing, mojeek, yandex), got %q",
				i, engine))
		}
	}

	positiveFloat("internetdb", "requests_per_second", c.InternetDB.RequestsPerSecond)
	nonNegativeFloat("internetdb", "backoff_seconds", c.InternetDB.BackoffSeconds)

	positiveInt("ip", "max_unique_ips", c.IP.MaxUniqueIPs)
	nonNegativeInt("ip", "max_reverse_queries", c.IP.MaxReverseQueries)
	positiveInt("ip", "resolve_workers", c.IP.ResolveWorkers)
	positiveFloat("ip", "ripestat_pace_seconds", c.IP.RipestatPaceSeconds)
	positiveFloat("ip", "ripestat_timeout_seconds", c.IP.RipestatTimeoutSeconds)
	positiveFloat("ip", "sweep_deadline_seconds", c.IP.SweepDeadlineSeconds)

	positiveInt("surface", "crawl_max_depth", c.Surface.CrawlMaxDepth)
	positiveInt("surface", "max_pages_per_host", c.Surface.MaxPagesPerHost)
	positiveInt("surface", "max_links_per_page", c.Surface.MaxLinksPerPage)
	positiveInt("surface", "max_bundles_per_host", c.Surface.MaxBundlesPerHost)
	positiveInt("surface", "max_chunks_per_bundle", c.Surface.MaxChunksPerBundle)
	positiveInt("surface", "max_endpoints_per_source", c.Surface.MaxEndpointsPerSource)
	positiveInt("surface", "max_secrets_per_source", c.Surface.MaxSecretsPerSource)
	nonNegativeInt("surface", "max_sitemaps_per_host", c.Surface.MaxSitemapsPerHost)
	nonNegativeInt("surface", "max_forms_per_page", c.Surface.MaxFormsPerPage)
	nonNegativeInt("surface", "max_custom_fields", c.Surface.MaxCustomFields)
	positiveInt("surface", "max_asset_versions_per_source", c.Surface.MaxAssetVersionsPerSource)
	nonNegativeInt("surface", "max_custom_field_matches", c.Surface.MaxCustomFieldMatches)
	nonNegativeInt("surface", "max_map_fetches_per_run", c.Surface.MaxMapFetchesPerRun)
	positiveInt("surface", "max_tech_labels_per_page", c.Surface.MaxTechLabelsPerPage)
	positiveInt("surface", "crawl_lanes", c.Surface.CrawlLanes)
	positiveInt("surface", "max_concurrent_per_ip", c.Surface.MaxConcurrentPerIP)
	if c.Surface.MaxConcurrentPerIP > maxConcurrentPerIPCeiling {
		errs = append(errs, fmt.Errorf(
			"surface.max_concurrent_per_ip exceeds the ceiling of %d", maxConcurrentPerIPCeiling))
	}
	positiveInt("surface", "tarpit_threshold", c.Surface.TarpitThreshold)
	nonNegativeFloat("surface", "tarpit_cooldown_seconds", c.Surface.TarpitCooldownSeconds)
	nonNegativeFloat("surface", "crawl_jitter", c.Surface.CrawlJitter)
	nonNegativeFloat("surface", "pulse_jitter", c.Surface.PulseJitter)
	nonNegativeInt("surface", "pulse_urls_cap", c.Surface.PulseURLsCap)
	positiveFloat("surface", "max_requests_per_second", c.Surface.MaxRequestsPerSecond)
	if c.Surface.MaxRequestsPerSecond > maxRateCeiling {
		errs = append(errs, fmt.Errorf(
			"surface.max_requests_per_second exceeds the ceiling of %v", maxRateCeiling))
	}
	positiveInt("surface", "burst", c.Surface.Burst)
	if c.Surface.Burst > maxBurstCeiling {
		errs = append(errs, fmt.Errorf(
			"surface.burst exceeds the ceiling of %d", maxBurstCeiling))
	}
	positiveFloat("surface", "pulse_requests_per_second", c.Surface.PulseRequestsPerSecond)
	positiveInt("surface", "pulse_max_workers", c.Surface.PulseMaxWorkers)
	positiveInt("surface", "pulse_host_cap", c.Surface.PulseHostCap)
	positiveInt("surface", "max_headers_per_page", c.Surface.MaxHeadersPerPage)
	positiveInt("surface", "max_header_value_bytes", c.Surface.MaxHeaderValueBytes)
	positiveInt("surface", "max_cookies_per_page", c.Surface.MaxCookiesPerPage)
	positiveInt("surface", "max_params_per_source", c.Surface.MaxParamsPerSource)
	positiveInt("surface", "max_id_shapes_per_source", c.Surface.MaxIDShapesPerSource)
	positiveInt("surface", "max_auth_headers_per_source", c.Surface.MaxAuthHeadersPerSource)
	positiveInt("surface", "max_host_tag_paths_per_host", c.Surface.MaxHostTagPathsPerHost)
	positiveInt("surface", "spec_probe_max_hosts", c.Surface.SpecProbeMaxHosts)
	positiveInt("surface", "spec_probe_paths_per_host", c.Surface.SpecProbePathsPerHost)
	positiveInt("surface", "max_spec_routes", c.Surface.MaxSpecRoutes)
	positiveInt("surface", "max_spec_params_per_route", c.Surface.MaxSpecParamsPerRoute)
	positiveInt("surface", "max_sinks_per_source", c.Surface.MaxSinksPerSource)
	positiveInt("surface", "max_sink_snippet_bytes", c.Surface.MaxSinkSnippetBytes)
	if c.Surface.SpecBodyMaxBytes <= 0 {
		errs = append(errs, fmt.Errorf("surface.spec_body_max_bytes must be positive, got %d", c.Surface.SpecBodyMaxBytes))
	}

	positiveFloat("fetch", "timeout_seconds", c.Fetch.TimeoutSeconds)
	positiveInt("fetch", "max_redirect_hops", c.Fetch.MaxRedirectHops)
	positiveInt64 := func(section, key string, value int64) {
		if value <= 0 {
			errs = append(errs, fmt.Errorf("%s.%s must be positive, got %d", section, key, value))
		}
	}
	positiveInt64("fetch", "max_body_bytes", c.Fetch.MaxBodyBytes)
	positiveInt64("fetch", "bundle_body_max_bytes", c.Fetch.BundleBodyMaxBytes)
	positiveInt64("fetch", "source_map_body_max_bytes", c.Fetch.SourceMapBodyMaxBytes)
	positiveInt("fetch", "default_view_limit", c.Fetch.DefaultViewLimit)
	positiveInt("fetch", "default_log_tail", c.Fetch.DefaultLogTail)

	nonNegativeInt("gate", "attribution_retry_count", c.Gate.AttributionRetryCount)
	nonNegativeFloat("gate", "attribution_retry_backoff_seconds", c.Gate.AttributionRetryBackoffSeconds)
	for i, org := range c.Gate.HostingASNOrgs {
		if strings.TrimSpace(org) == "" {
			errs = append(errs, fmt.Errorf("gate.hosting_asn_orgs[%d] must not be blank", i))
		}
	}
	if len(c.Gate.ForceActive) > 0 {
		if err := validateHostnames("gate.force_active", c.Gate.ForceActive); err != nil {
			errs = append(errs, err)
		}
	}
	if len(c.Gate.ForceInactive) > 0 {
		if err := validateHostnames("gate.force_inactive", c.Gate.ForceInactive); err != nil {
			errs = append(errs, err)
		}
	}

	positiveInt("catchall", "probes", c.Catchall.Probes)
	positiveInt("catchall", "max_workers", c.Catchall.MaxWorkers)
	positiveFloat("catchall", "max_requests_per_second", c.Catchall.MaxRequestsPerSecond)
	if c.Catchall.MaxRequestsPerSecond > maxRateCeiling {
		errs = append(errs, fmt.Errorf(
			"catchall.max_requests_per_second exceeds the ceiling of %v", maxRateCeiling))
	}
	positiveInt("catchall", "burst", c.Catchall.Burst)
	if c.Catchall.Burst > maxBurstCeiling {
		errs = append(errs, fmt.Errorf(
			"catchall.burst exceeds the ceiling of %d", maxBurstCeiling))
	}

	positiveInt("enum", "max_hosts", c.Enum.MaxHosts)
	positiveInt("enum", "max_requests", c.Enum.MaxRequests)
	if c.Enum.BaselineProbes < 2 {
		errs = append(errs, fmt.Errorf(
			"enum.baseline_probes must be at least 2, got %d", c.Enum.BaselineProbes))
	}
	if c.Enum.MaxBodyBytes <= 0 {
		errs = append(errs, fmt.Errorf(
			"enum.max_body_bytes must be positive, got %d", c.Enum.MaxBodyBytes))
	}
	positiveFloat("enum", "max_requests_per_second", c.Enum.MaxRequestsPerSecond)
	if c.Enum.MaxRequestsPerSecond > maxRateCeiling {
		errs = append(errs, fmt.Errorf(
			"enum.max_requests_per_second exceeds the ceiling of %v", maxRateCeiling))
	}
	positiveInt("enum", "burst", c.Enum.Burst)
	if c.Enum.Burst > maxBurstCeiling {
		errs = append(errs, fmt.Errorf(
			"enum.burst exceeds the ceiling of %d", maxBurstCeiling))
	}
	nonNegativeFloat("enum", "jitter", c.Enum.Jitter)

	positiveFloat("cve", "nvd_pace_seconds", c.CVE.NVDPaceSeconds)
	positiveInt("cve", "max_products_per_pass", c.CVE.MaxProductsPerPass)
	positiveInt("cve", "result_cap", c.CVE.ResultCap)
	positiveInt("cve", "epss_batch_size", c.CVE.EPSSBatchSize)
	positiveInt("cve", "memo_ttl_hours", c.CVE.MemoTTLHours)

	positiveInt("logs", "keep_runs", c.Logs.KeepRuns)
	positiveInt("logs", "max_events_per_run", c.Logs.MaxEventsPerRun)

	positiveInt("storage", "max_section_records", c.Storage.MaxSectionRecords)
	positiveInt64("storage", "max_blob_bytes_per_target", c.Storage.MaxBlobBytesPerTarget)

	positiveFloat("nmap", "timeout_seconds", c.Nmap.TimeoutSeconds)
	positiveInt("nmap", "max_ips_per_run", c.Nmap.MaxIPsPerRun)
	switch c.Nmap.ScanType {
	case ScanAuto, ScanSyn, ScanConnect:
	default:
		errs = append(errs, fmt.Errorf("nmap.scan_type must be auto, syn, or connect, got %q", c.Nmap.ScanType))
	}
	for _, port := range c.Nmap.ExtraPorts {
		if port <= 0 || port > 65535 {
			errs = append(errs, fmt.Errorf("nmap.extra_ports entry %d is not a valid TCP port", port))
		}
	}

	positiveFloat("render", "timeout_seconds", c.Render.TimeoutSeconds)
	if c.Render.TimeoutSeconds > maxRenderTimeoutSeconds {
		errs = append(errs, fmt.Errorf(
			"render.timeout_seconds exceeds the ceiling of %v", maxRenderTimeoutSeconds))
	}
	positiveInt("render", "max_renders_per_host", c.Render.MaxRendersPerHost)
	positiveInt("render", "max_concurrent", c.Render.MaxConcurrent)
	if c.Render.MaxConcurrent > maxRenderConcurrent {
		errs = append(errs, fmt.Errorf(
			"render.max_concurrent exceeds the ceiling of %d", maxRenderConcurrent))
	}
	positiveInt("render", "max_requests_per_render", c.Render.MaxRequestsPerRender)
	if c.Render.MaxRequestsPerRender > maxRenderRequestsPerRender {
		errs = append(errs, fmt.Errorf(
			"render.max_requests_per_render exceeds the ceiling of %d", maxRenderRequestsPerRender))
	}
	positiveInt64("render", "body_bytes_cap", c.Render.BodyBytesCap)
	if c.Render.BodyBytesCap > maxRenderBodyBytesCap {
		errs = append(errs, fmt.Errorf(
			"render.body_bytes_cap exceeds the ceiling of %d", maxRenderBodyBytesCap))
	}

	// dns.upstream: empty means the system resolver; anything set must
	// be a host or host:port, so a malformed value fails startup
	// instead of failing every lookup mid-run.
	if u := c.DNS.Upstream; u != "" && !dnsUpstreamShaped(u) {
		errs = append(errs, fmt.Errorf("dns.upstream %q is not a host or host:port", u))
	}

	for i, header := range c.Identity.Headers {
		if err := validateHeaderName(header.Name); err != nil {
			errs = append(errs, fmt.Errorf("identity.headers[%d].name: %w", i, err))
		}
		if err := validateHeaderValue(header.Value); err != nil {
			errs = append(errs, fmt.Errorf("identity.headers[%d].value: %w", i, err))
		}
		for j := 0; j < i; j++ {
			if strings.EqualFold(c.Identity.Headers[j].Name, header.Name) {
				errs = append(errs, fmt.Errorf(
					"identity.headers[%d].name %q repeats identity.headers[%d] (field names are case-insensitive)",
					i, header.Name, j))
			}
		}
	}

	if len(errs) > 0 {
		return errors.Join(errs...)
	}
	return nil
}

// dnsUpstreamShaped reports whether the value reads as a resolver
// address: a hostname or IP, optionally with a port. SplitHostPort
// splits "https://dns.example.com" into a bare "https", so the check
// looks for a scheme marker first and the name pattern rejects the
// punctuation-only remainder.
func dnsUpstreamShaped(value string) bool {
	if strings.Contains(value, "://") {
		return false
	}
	host := value
	if hostPort, _, err := net.SplitHostPort(value); err == nil {
		host = hostPort
	}
	if strings.ContainsAny(host, "/:?#") {
		return false
	}
	return net.ParseIP(host) != nil || dnsUpstreamNamePattern.MatchString(strings.ToLower(host))
}

func validateHostnames(section string, hostnames []string) error {
	var errs []error
	for _, hostname := range hostnames {
		if hostname == "" || strings.ContainsAny(hostname, " /\\") {
			errs = append(errs, fmt.Errorf("%s entry %q is not a hostname", section, hostname))
		}
	}
	if len(errs) > 0 {
		return errors.Join(errs...)
	}
	return nil
}

// validateHeaderName enforces the RFC 7230 token grammar for a header
// field name: an empty name or any byte outside the token set fails
// startup, so a broken entry never reaches a request mid-run. The
// error names the offending byte, like the value-side sibling.
func validateHeaderName(name string) error {
	if name == "" {
		return fmt.Errorf("must not be empty")
	}
	for i, r := range name {
		if isRFC7230TokenChar(r) {
			continue
		}
		return fmt.Errorf(
			"byte %d (%q) is not a header field name token (RFC 7230)", i, r)
	}
	return nil
}

// validateHeaderValue enforces the RFC 7230 field-content grammar for
// a header field value: printable ASCII plus space and horizontal tab.
// Control characters and CR/LF anywhere in the value would terminate
// or rewrite the request line, so they fail startup. The error names
// the offending byte so a mangled operator file is diagnosable.
func validateHeaderValue(value string) error {
	for i, r := range value {
		if r == '\t' || (r >= 0x20 && r <= 0x7e) {
			continue
		}
		return fmt.Errorf(
			"byte %d (%q) is not field content (printable ASCII, space, or tab)", i, r)
	}
	return nil
}

func isRFC7230TokenChar(r rune) bool {
	switch {
	case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		return true
	}
	return strings.ContainsRune("!#$%&'*+-.^_`|~", r)
}
