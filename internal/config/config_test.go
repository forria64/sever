// Package config test: strict decode, layering, validation, seeding.
package config

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestStrictDecodeRejectsUnknownKeys(t *testing.T) {
	dir := writeConfigDir(t, defaultConfigTOML+"\n[future_section]\nkey = 1\n")
	_, err := Load(dir)
	if err == nil {
		t.Fatal("unknown section must fail")
	}
	if !strings.Contains(err.Error(), "unknown config keys") ||
		!strings.Contains(err.Error(), "future_section.key") {
		t.Fatalf("wrong error: %v", err)
	}
}

func TestStrictDecodeRejectsUnknownKeyInKnownSection(t *testing.T) {
	dir := writeConfigDir(t, strings.Replace(defaultConfigTOML,
		"max_concurrent_jobs = 1", "max_concurrent_jobs = 1\nwrong_key = 2", 1))
	_, err := Load(dir)
	if err == nil || !strings.Contains(err.Error(), "jobs.wrong_key") {
		t.Fatalf("wrong error: %v", err)
	}
}

func TestOperatorValuesOverrideTemplate(t *testing.T) {
	dir := writeConfigDir(t, strings.Replace(defaultConfigTOML,
		"max_concurrent_jobs = 1", "max_concurrent_jobs = 3", 1))
	cfg, err := Load(dir)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Jobs.MaxConcurrentJobs != 3 {
		t.Fatalf("operator value lost: %d", cfg.Jobs.MaxConcurrentJobs)
	}
	if cfg.Surface.MaxPagesPerHost != 75 {
		t.Fatalf("template default lost: %d", cfg.Surface.MaxPagesPerHost)
	}
}

func TestValidationRejectsBadValues(t *testing.T) {
	dir := writeConfigDir(t, strings.Replace(defaultConfigTOML,
		"max_requests_per_second = 2.0", "max_requests_per_second = 200.0", 1))
	_, err := Load(dir)
	if err == nil || !strings.Contains(err.Error(), "max_requests_per_second") {
		t.Fatalf("rate ceiling must fail validation: %v", err)
	}
}

func TestValidationRejectsBadScanType(t *testing.T) {
	dir := writeConfigDir(t, strings.Replace(defaultConfigTOML,
		"scan_type = \"auto\"", "scan_type = \"stealth\"", 1))
	_, err := Load(dir)
	if err == nil || !strings.Contains(err.Error(), "scan_type") {
		t.Fatalf("bad scan_type must fail: %v", err)
	}
}

func TestValidationRejectsDorkWithoutDomainToken(t *testing.T) {
	dir := writeConfigDir(t, strings.Replace(defaultConfigTOML,
		"dorks = [\"site:{domain} -site:www.{domain}\"]", "dorks = [\"site:example.com\"]", 1))
	_, err := Load(dir)
	if err == nil || !strings.Contains(err.Error(), "{domain}") {
		t.Fatalf("dork without the {domain} token must fail validation: %v", err)
	}
}

func TestValidationRejectsUnknownDorkEngine(t *testing.T) {
	dir := writeConfigDir(t, strings.Replace(defaultConfigTOML,
		"\"mojeek\", \"yandex\"]", "\"mojeek\", \"yandex\", \"google\"]", 1))
	_, err := Load(dir)
	if err == nil || !strings.Contains(err.Error(), "dork_engines") {
		t.Fatalf("unknown dork engine must fail validation: %v", err)
	}
}

func TestDorkDefaultsLoad(t *testing.T) {
	cfg, err := LoadDefault()
	if err != nil {
		t.Fatalf("LoadDefault: %v", err)
	}
	if len(cfg.Scout.Dorks) != 1 || !strings.Contains(cfg.Scout.Dorks[0], "{domain}") {
		t.Fatalf("default dork list missing: %v", cfg.Scout.Dorks)
	}
	wantEngines := []string{"duckduckgo", "bing", "mojeek", "yandex"}
	if !slices.Equal(cfg.Scout.DorkEngines, wantEngines) {
		t.Fatalf("default dork engines wrong: %v", cfg.Scout.DorkEngines)
	}
	if cfg.Scout.DorkTimeoutSeconds != 120 {
		t.Fatalf("dork_timeout_seconds = %d, want 120", cfg.Scout.DorkTimeoutSeconds)
	}
	if cfg.Scout.DDGPaceSeconds != 10.0 || cfg.Scout.BingPaceSeconds != 15.0 {
		t.Fatalf("pace defaults wrong: ddg=%v bing=%v", cfg.Scout.DDGPaceSeconds, cfg.Scout.BingPaceSeconds)
	}
	if cfg.Scout.MojeekPaceSeconds != 10.0 || cfg.Scout.YandexPaceSeconds != 15.0 {
		t.Fatalf("pace defaults wrong: mojeek=%v yandex=%v",
			cfg.Scout.MojeekPaceSeconds, cfg.Scout.YandexPaceSeconds)
	}
	if cfg.Scout.DorkMaxPages != 5 || cfg.Scout.MaxDorkRequests != 30 {
		t.Fatalf("cap defaults wrong: pages=%d requests=%d", cfg.Scout.DorkMaxPages, cfg.Scout.MaxDorkRequests)
	}
	if !cfg.Surface.PulseUnknownHosts {
		t.Fatal("pulse_unknown_hosts default must be true")
	}
	if cfg.Surface.PulseHostCap != 500 {
		t.Fatalf("pulse_host_cap = %d, want 500", cfg.Surface.PulseHostCap)
	}
}

func TestStorageAndMapCapDefaultsLoad(t *testing.T) {
	cfg, err := LoadDefault()
	if err != nil {
		t.Fatalf("LoadDefault: %v", err)
	}
	if cfg.Fetch.SourceMapBodyMaxBytes != int64(32<<20) {
		t.Fatalf("source_map_body_max_bytes = %d", cfg.Fetch.SourceMapBodyMaxBytes)
	}
	if cfg.Storage.MaxBlobBytesPerTarget != int64(512<<20) {
		t.Fatalf("max_blob_bytes_per_target = %d", cfg.Storage.MaxBlobBytesPerTarget)
	}
}

func TestValidationRejectsNonPositiveMapAndBlobCaps(t *testing.T) {
	tests := []struct {
		name string
		old  string
		new  string
		want string
	}{
		{
			name: "map cap zero",
			old:  "source_map_body_max_bytes = 33554432",
			new:  "source_map_body_max_bytes = 0",
			want: "source_map_body_max_bytes",
		},
		{
			name: "blob cap negative",
			old:  "max_blob_bytes_per_target = 536870912",
			new:  "max_blob_bytes_per_target = -1",
			want: "max_blob_bytes_per_target",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			dir := writeConfigDir(t, strings.Replace(defaultConfigTOML, test.old, test.new, 1))
			_, err := Load(dir)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("want error naming %s, got %v", test.want, err)
			}
		})
	}
}

func TestEnumDefaultsLoad(t *testing.T) {
	cfg, err := LoadDefault()
	if err != nil {
		t.Fatalf("LoadDefault: %v", err)
	}
	if !cfg.Enum.Enabled {
		t.Fatal("enum.enabled default must be true")
	}
	if cfg.Enum.MaxHosts != 50 || cfg.Enum.MaxRequests != 2000 || cfg.Enum.BaselineProbes != 3 {
		t.Fatalf("enum cap defaults wrong: %+v", cfg.Enum)
	}
}

func TestValidationRejectsBadEnumValues(t *testing.T) {
	tests := []struct {
		from string
		to   string
		want string
	}{
		{`baseline_probes = 3`, `baseline_probes = 1`, "at least 2"},
		{`burst = 4`, `burst = 99`, "exceeds the ceiling"},
		{
			"max_requests_per_second = 2.0\nburst = 4",
			"max_requests_per_second = 99.0\nburst = 4",
			"exceeds the ceiling",
		},
	}
	for _, test := range tests {
		dir := writeConfigDir(t, strings.Replace(defaultConfigTOML, test.from, test.to, 1))
		_, err := Load(dir)
		if err == nil || !strings.Contains(err.Error(), test.want) {
			t.Fatalf("%s: got %v, want error containing %q", test.to, err, test.want)
		}
	}
}

func TestRenderDefaultsValidateAndStayOn(t *testing.T) {
	cfg, err := LoadDefault()
	if err != nil {
		t.Fatalf("LoadDefault: %v", err)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("default render config must validate: %v", err)
	}
	if !cfg.Render.Enabled {
		t.Fatal("render lane default must be on (nmap-style: absent driver skips loudly)")
	}
	if cfg.Render.TimeoutSeconds != 30.0 ||
		cfg.Render.MaxRendersPerHost != 5 ||
		cfg.Render.MaxConcurrent != 1 ||
		cfg.Render.MaxRequestsPerRender != 50 ||
		cfg.Render.BodyBytesCap != 16777216 {
		t.Fatalf("render defaults drifted: %+v", cfg.Render)
	}
}

func TestValidationRejectsBadRenderValues(t *testing.T) {
	tests := []struct {
		name string
		from string
		to   string
		want string
	}{
		{
			name: "zero timeout",
			from: "timeout_seconds = 30.0",
			to:   "timeout_seconds = 0.0",
			want: "render.timeout_seconds",
		},
		{
			name: "zero render budget",
			from: "max_renders_per_host = 5",
			to:   "max_renders_per_host = 0",
			want: "render.max_renders_per_host",
		},
		{
			name: "zero concurrency",
			from: "max_concurrent = 1",
			to:   "max_concurrent = 0",
			want: "render.max_concurrent",
		},
		{
			name: "zero request budget",
			from: "max_requests_per_render = 50",
			to:   "max_requests_per_render = 0",
			want: "render.max_requests_per_render",
		},
		{
			name: "zero body cap",
			from: "body_bytes_cap = 16777216",
			to:   "body_bytes_cap = 0",
			want: "render.body_bytes_cap",
		},
		{
			name: "timeout ceiling",
			from: "timeout_seconds = 30.0",
			to:   "timeout_seconds = 601.0",
			want: "render.timeout_seconds exceeds",
		},
		{
			name: "concurrency ceiling",
			from: "max_concurrent = 1",
			to:   "max_concurrent = 17",
			want: "render.max_concurrent exceeds",
		},
		{
			name: "request budget ceiling",
			from: "max_requests_per_render = 50",
			to:   "max_requests_per_render = 501",
			want: "render.max_requests_per_render exceeds",
		},
		{
			name: "body cap ceiling",
			from: "body_bytes_cap = 16777216",
			to:   "body_bytes_cap = 67108865",
			want: "render.body_bytes_cap exceeds",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			replaced := strings.Replace(defaultConfigTOML, test.from, test.to, 1)
			if replaced == defaultConfigTOML {
				t.Fatalf("anchor %q not found in template", test.from)
			}
			dir := writeConfigDir(t, replaced)
			_, err := Load(dir)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("%s: got %v, want error containing %q",
					test.name, err, test.want)
			}
		})
	}
}

func TestValidationRejectsUnknownRenderKey(t *testing.T) {
	dir := writeConfigDir(t, strings.Replace(defaultConfigTOML,
		"driver_path = \"\"", "wrong_key = 1\ndriver_path = \"\"", 1))
	_, err := Load(dir)
	if err == nil || !strings.Contains(err.Error(), "render.wrong_key") {
		t.Fatalf("unknown render key must fail: %v", err)
	}
}

// writeConfigDir materializes a config tree with the given content as
// its default.toml.
func writeConfigDir(t *testing.T, content string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "default.toml"), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestResolvePathsHonorsEnvOverrides(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	override := t.TempDir()
	t.Setenv("SEVER_CONFIG", override)

	paths, err := ResolvePaths()
	if err != nil {
		t.Fatalf("ResolvePaths: %v", err)
	}
	if filepath.Base(paths.ConfigDir) != "config" || filepath.Dir(paths.ConfigDir) != override {
		t.Fatalf("SEVER_CONFIG override lost: %s", paths.ConfigDir)
	}
	if filepath.Base(paths.SignaturesDir) != "signatures" || filepath.Dir(paths.SignaturesDir) != override {
		t.Fatalf("signatures dir not relocated with the tree: %s", paths.SignaturesDir)
	}
	if filepath.Base(filepath.Dir(paths.TargetsDir)) != "sever" {
		t.Fatalf("unexpected targets dir: %s", paths.TargetsDir)
	}
}

// TestSeedRestoresBaseAndLeavesOperatorFiles pins the ownership
// contract: a modified base file is rewritten from the embedded set,
// an operator overlay outside base/ stays byte-identical.
func TestSeedRestoresBaseAndLeavesOperatorFiles(t *testing.T) {
	paths := Paths{
		ConfigDir:     filepath.Join(t.TempDir(), "config"),
		SignaturesDir: filepath.Join(t.TempDir(), "signatures"),
		TargetsDir:    t.TempDir(),
		CacheDir:      t.TempDir(),
	}
	base := []SeedFile{
		{Name: "tech-literals.toml", Content: []byte("schema_version = 1\n")},
		{Name: "secrets.toml", Content: []byte("schema_version = 1\n")},
	}
	if err := Seed(paths, base); err != nil {
		t.Fatalf("Seed: %v", err)
	}

	basePath := filepath.Join(paths.SignaturesDir, "base", "tech-literals.toml")
	if err := os.WriteFile(basePath, []byte("# operator tampering\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	overlayPath := filepath.Join(paths.SignaturesDir, "20-operator.toml")
	if err := os.WriteFile(overlayPath, []byte("# operator overlay\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfgBasePath := filepath.Join(paths.ConfigDir, "default.toml")
	original, err := os.ReadFile(cfgBasePath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgBasePath, []byte("# tampered template\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := Seed(paths, base); err != nil {
		t.Fatalf("second Seed: %v", err)
	}

	restored, err := os.ReadFile(basePath)
	if err != nil {
		t.Fatal(err)
	}
	if string(restored) != "schema_version = 1\n" {
		t.Fatalf("modified base file not restored: %q", restored)
	}
	cfgRestored, err := os.ReadFile(cfgBasePath)
	if err != nil {
		t.Fatal(err)
	}
	if string(cfgRestored) != string(original) {
		t.Fatal("modified config template not restored")
	}
	overlay, err := os.ReadFile(overlayPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(overlay) != "# operator overlay\n" {
		t.Fatal("seed touched an operator overlay")
	}
}

// TestSeedReconcilesStaleBaseFiles pins the reconciliation rule: a
// base-side file the embedded set no longer carries is removed at the
// next startup.
func TestSeedReconcilesStaleBaseFiles(t *testing.T) {
	paths := Paths{
		ConfigDir:     filepath.Join(t.TempDir(), "config"),
		SignaturesDir: filepath.Join(t.TempDir(), "signatures"),
		TargetsDir:    t.TempDir(),
		CacheDir:      t.TempDir(),
	}
	base := []SeedFile{{Name: "tech-literals.toml", Content: []byte("schema_version = 1\n")}}
	if err := Seed(paths, base); err != nil {
		t.Fatalf("Seed: %v", err)
	}
	retired := filepath.Join(paths.SignaturesDir, "base", "retired.toml")
	if err := os.WriteFile(retired, []byte("schema_version = 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := Seed(paths, base); err != nil {
		t.Fatalf("second Seed: %v", err)
	}
	if _, err := os.Stat(retired); !os.IsNotExist(err) {
		t.Fatalf("stale base file survived reconciliation: %v", err)
	}
}

// TestLoadLayersOperatorFilesOverDefault pins the directory layering:
// later operator files win field-level replacement, keys only in an
// earlier file survive, and an unknown key fails naming its file.
func TestLoadLayersOperatorFilesOverDefault(t *testing.T) {
	dir := writeConfigDir(t, defaultConfigTOML)
	first := filepath.Join(dir, "10-first.toml")
	firstContent := "[jobs]\nmax_concurrent_jobs = 4\n\n[surface]\nmax_requests_per_second = 3.0\n"
	if err := os.WriteFile(first, []byte(firstContent), 0o644); err != nil {
		t.Fatal(err)
	}
	second := filepath.Join(dir, "20-second.toml")
	secondContent := "[jobs]\nmax_concurrent_jobs = 6\n"
	if err := os.WriteFile(second, []byte(secondContent), 0o644); err != nil {
		t.Fatal(err)
	}

	cfg, err := Load(dir)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Jobs.MaxConcurrentJobs != 6 {
		t.Fatalf("later operator file must win: %d", cfg.Jobs.MaxConcurrentJobs)
	}
	if cfg.Surface.MaxRequestsPerSecond != 3.0 {
		t.Fatalf("key only in the earlier file lost: %v", cfg.Surface.MaxRequestsPerSecond)
	}

	if err := os.WriteFile(second, []byte("[jobs]\nwrong_key = 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err = Load(dir)
	if err == nil {
		t.Fatal("unknown key in the second operator file must fail")
	}
}

func TestLoadRejectsMissingDefault(t *testing.T) {
	_, err := Load(filepath.Join(t.TempDir(), "missing"))
	if err == nil {
		t.Fatal("missing config default must fail")
	}
}

func TestLoadRejectsEmptyPath(t *testing.T) {
	_, err := Load("")
	if err == nil || !strings.Contains(err.Error(), "empty") {
		t.Fatalf("empty path must fail: %v", err)
	}
}

// TestValidateRejectsNonFiniteFloats pins the AGENTS.md law: TOML
// nan/inf literals survive decode as Go NaN/Inf and Validate rejects
// them by name.
func TestValidateRejectsNonFiniteFloats(t *testing.T) {
	tests := []struct {
		name    string
		old     string
		setting string
	}{
		{"nan", "max_requests_per_second = 10.0", "max_requests_per_second = nan"},
		{"positive inf", "max_requests_per_second = 10.0", "max_requests_per_second = inf"},
		{"negative inf", "max_requests_per_second = 10.0", "max_requests_per_second = -inf"},
		{"nvd nan", "nvd_pace_seconds = 6.5", "nvd_pace_seconds = nan"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			// Load runs Validate internally, so the rejection surfaces
			// as a Load error naming the key and its finiteness.
			_, err := Load(writeConfigDir(t, strings.Replace(defaultConfigTOML, test.old, test.setting, 1)))
			if err == nil {
				t.Fatalf("load with %s must fail validation", test.setting)
			}
			if !strings.Contains(err.Error(), "finite") {
				t.Fatalf("error should name finiteness: %v", err)
			}
		})
	}
}

// TestValidateRejectsMalformedUpstream pins the dns.upstream boundary
// check: empty passes (system resolver), a host or host:port passes,
// and a scheme-bearing or punctuation-only value fails startup.
func TestValidateRejectsMalformedUpstream(t *testing.T) {
	tests := []struct {
		name     string
		upstream string
		wantErr  bool
	}{
		{"empty uses system resolver", "", false},
		{"ip address", "192.0.2.53", false},
		{"ip with port", "192.0.2.53:53", false},
		{"hostname", "dns.example.com", false},
		{"hostname with port", "dns.example.com:53", false},
		{"scheme rejected", "https://dns.example.com", true},
		{"path rejected", "dns.example.com/resolver", true},
		{"punctuation rejected", "://", true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cfg, err := Load(writeConfigDir(t, defaultConfigTOML))
			if err != nil {
				t.Fatal(err)
			}
			cfg.DNS.Upstream = test.upstream
			err = cfg.Validate()
			if (err != nil) != test.wantErr {
				t.Fatalf("Validate(upstream=%q) err = %v, wantErr %v", test.upstream, err, test.wantErr)
			}
		})
	}
}

// TestValidateIdentityHeaders pins the identity-header boundary:
// valid RFC 7230 name/value pairs pass, and an empty name, a
// non-token name character, or a control character or newline in the
// value fails startup.
func TestValidateIdentityHeaders(t *testing.T) {
	tests := []struct {
		name    string
		headers []HeaderConfig
		wantErr bool
	}{
		{
			name:    "empty list passes",
			headers: nil,
			wantErr: false,
		},
		{
			name:    "valid research header",
			headers: []HeaderConfig{{Name: "X-HackerOne-Research", Value: "h1username"}},
			wantErr: false,
		},
		{
			name:    "empty value allowed, name checked",
			headers: []HeaderConfig{{Name: "X-Empty", Value: ""}},
			wantErr: false,
		},
		{
			name:    "empty name rejected",
			headers: []HeaderConfig{{Name: "", Value: "x"}},
			wantErr: true,
		},
		{
			name:    "space in name rejected",
			headers: []HeaderConfig{{Name: "Bad Header", Value: "x"}},
			wantErr: true,
		},
		{
			name:    "newline in value rejected",
			headers: []HeaderConfig{{Name: "X-Ok", Value: "line\ninjected"}},
			wantErr: true,
		},
		{
			name:    "carriage return in value rejected",
			headers: []HeaderConfig{{Name: "X-Ok", Value: "line\rinjected"}},
			wantErr: true,
		},
		{
			name:    "control character in value rejected",
			headers: []HeaderConfig{{Name: "X-Ok", Value: "x\x00y"}},
			wantErr: true,
		},
		{
			name:    "tab in value allowed",
			headers: []HeaderConfig{{Name: "X-Ok", Value: "a\tb"}},
			wantErr: false,
		},
		{
			name: "case-differing duplicate name rejected",
			headers: []HeaderConfig{
				{Name: "X-HackerOne-Research", Value: "one"},
				{Name: "x-hackerone-research", Value: "two"},
			},
			wantErr: true,
		},
		{
			name:    "non-ascii in value rejected",
			headers: []HeaderConfig{{Name: "X-Ok", Value: "café"}},
			wantErr: true,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cfg, err := LoadDefault()
			if err != nil {
				t.Fatal(err)
			}
			cfg.Identity.Headers = test.headers
			err = cfg.Validate()
			if (err != nil) != test.wantErr {
				t.Fatalf("Validate(headers=%+v) err = %v, wantErr %v", test.headers, err, test.wantErr)
			}
			if err != nil && !strings.Contains(err.Error(), "identity.headers") {
				t.Fatalf("error must name the offending key: %v", err)
			}
		})
	}
}

// TestIdentityHeadersDecodeFromOperatorFile pins the wire shape: an
// operator file feeding an array of inline tables decodes into the
// Identity section.
func TestIdentityHeadersDecodeFromOperatorFile(t *testing.T) {
	dir := writeConfigDir(t, strings.Replace(defaultConfigTOML,
		"headers = []",
		"headers = [{ name = \"X-HackerOne-Research\", value = \"h1username\" }]", 1))
	cfg, err := Load(dir)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(cfg.Identity.Headers) != 1 ||
		cfg.Identity.Headers[0].Name != "X-HackerOne-Research" ||
		cfg.Identity.Headers[0].Value != "h1username" {
		t.Fatalf("headers wrong: %+v", cfg.Identity.Headers)
	}
}

func TestNewTunableKeysLoad(t *testing.T) {
	cfg, err := LoadDefault()
	if err != nil {
		t.Fatalf("LoadDefault: %v", err)
	}
	if cfg.Scout.ArchiveTimeoutSeconds != 75 ||
		cfg.Scout.ArchiveWorkers != 4 ||
		cfg.Scout.ResolutionWorkers != 8 ||
		cfg.Scout.DNSQueryTimeoutSeconds != 5.0 ||
		cfg.IP.ResolveWorkers != 8 ||
		cfg.Surface.CrawlLanes != 4 ||
		cfg.Surface.MaxConcurrentPerIP != 2 ||
		cfg.Surface.TarpitThreshold != 3 ||
		cfg.Surface.TarpitCooldownSeconds != 300.0 ||
		cfg.Surface.CrawlRetryPass != true ||
		cfg.Surface.CrawlJitter != 0.5 ||
		cfg.Surface.PulseJitter != 0.2 ||
		cfg.Fetch.DefaultViewLimit != 50 ||
		cfg.Fetch.DefaultLogTail != 50 {
		t.Fatalf("new tunable defaults wrong: %+v %+v", cfg.Scout, cfg.Surface)
	}
	// Removed keys must be gone from the template: loading fails
	// loudly if the TOML still carried them.
	// (PlatformMaxPages and MaxFileBytes no longer exist as fields,
	// so their presence in the TOML would fail strict decode above.)
}

func TestValidateRejectsPerIPConcurrencyAboveCeiling(t *testing.T) {
	dir := writeConfigDir(t, strings.Replace(defaultConfigTOML,
		"max_concurrent_per_ip = 2", "max_concurrent_per_ip = 9", 1))
	_, err := Load(dir)
	if err == nil || !strings.Contains(err.Error(), "max_concurrent_per_ip") {
		t.Fatalf("per-IP ceiling must fail: %v", err)
	}
}

func TestValidateRejectsZeroTarpitThreshold(t *testing.T) {
	dir := writeConfigDir(t, strings.Replace(defaultConfigTOML,
		"tarpit_threshold = 3", "tarpit_threshold = 0", 1))
	_, err := Load(dir)
	if err == nil || !strings.Contains(err.Error(), "tarpit_threshold") {
		t.Fatalf("zero tarpit threshold must fail: %v", err)
	}
}
