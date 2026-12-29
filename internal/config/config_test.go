// Package config test: strict decode, layering, validation, seeding.
package config

import (
	"net"
	"os"
	"path/filepath"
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
		!strings.Contains(err.Error(), "future_section.key") ||
		!strings.Contains(err.Error(), filepath.Join(dir, "default.toml")) {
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
}

func TestDefaultLaneAndLogContract(t *testing.T) {
	cfg, err := LoadDefault()
	if err != nil {
		t.Fatalf("LoadDefault: %v", err)
	}
	if !cfg.Render.Enabled || !cfg.Enum.Enabled || !cfg.Nmap.Enabled {
		t.Fatalf("optional lanes must be enabled by default: render=%t enum=%t nmap=%t",
			cfg.Render.Enabled, cfg.Enum.Enabled, cfg.Nmap.Enabled)
	}
	if cfg.Logs.MaxEntryBytes <= 0 || cfg.Logs.MaxEventChars <= 0 ||
		cfg.Logs.MaxRefs <= 0 || cfg.Logs.MaxRefBytes <= 0 {
		t.Fatalf("target log caps must be positive: %+v", cfg.Logs)
	}
	if cfg.Render.MaxRendersPerHost <= 0 || cfg.Render.BodyBytesCap <= 0 {
		t.Fatalf("render lane caps must be positive: %+v", cfg.Render)
	}
}

func TestDefaultServiceConfigSatisfiesValidationInvariants(t *testing.T) {
	cfg, err := LoadDefault()
	if err != nil {
		t.Fatalf("LoadDefault: %v", err)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("default config must validate: %v", err)
	}
	if _, err := HostKeyPath(cfg.TUI.SSHHostKeyPath); err != nil {
		t.Fatalf("default host key path rejected: %v", err)
	}
	if cfg.TUI.SSHEnabled {
		host, _, err := net.SplitHostPort(cfg.TUI.SSHListen)
		if err != nil || !isLoopbackListenHost(host) {
			t.Fatalf("SSH-enabled default listen %q must be loopback host:port", cfg.TUI.SSHListen)
		}
	}
	probe := *cfg
	probe.TUI.SSHEnabled = true
	probe.TUI.SSHListen = "0.0.0.0:23234"
	if err := probe.Validate(); err == nil {
		t.Fatal("non-loopback SSH listener must fail validation when SSH is enabled")
	}
	probe = *cfg
	probe.TUI.SSHHostKeyPath = "/tmp/$HOME/host_key"
	if err := probe.Validate(); err == nil {
		t.Fatal("environment expansion in ssh_host_key_path must fail validation")
	}
	probe = *cfg
	probe.TUI.Theme = "solarized"
	if err := probe.Validate(); err == nil {
		t.Fatal("invalid theme mode must fail validation")
	}
}

func TestValidationRejectsNonLoopbackSSHListen(t *testing.T) {
	tests := []struct {
		name string
		old  string
		new  string
		want string
	}{
		{
			name: "wildcard host",
			old:  `ssh_listen = "127.0.0.1:23234"`,
			new:  `ssh_listen = "0.0.0.0:23234"`,
			want: "loopback",
		},
		{
			name: "public host",
			old:  `ssh_listen = "127.0.0.1:23234"`,
			new:  `ssh_listen = "192.0.2.10:23234"`,
			want: "loopback",
		},
		{
			name: "bad port",
			old:  `ssh_listen = "127.0.0.1:23234"`,
			new:  `ssh_listen = "127.0.0.1:70000"`,
			want: "1-65535",
		},
		{
			name: "malformed listen",
			old:  `ssh_listen = "127.0.0.1:23234"`,
			new:  `ssh_listen = "127.0.0.1"`,
			want: "host:port",
		},
		{
			name: "bad theme",
			old:  `theme = "auto"`,
			new:  `theme = "solarized"`,
			want: "theme",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			base := strings.Replace(defaultConfigTOML,
				"ssh_enabled = false", "ssh_enabled = true", 1)
			dir := writeConfigDir(t, strings.Replace(base, test.old, test.new, 1))
			_, err := Load(dir)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("want error naming %s, got %v", test.want, err)
			}
		})
	}
}

func TestValidationRejectsRelativeSSHHostKeyPath(t *testing.T) {
	for _, keyPath := range []string{"ssh_host_ed25519", "../host_key", "relative/key"} {
		dir := writeConfigDir(t, strings.Replace(defaultConfigTOML,
			`ssh_host_key_path = ""`, `ssh_host_key_path = "`+keyPath+`"`, 1))
		if _, err := Load(dir); err == nil || !strings.Contains(err.Error(), "ssh_host_key_path") {
			t.Fatalf("key path %q accepted: %v", keyPath, err)
		}
	}
}

func TestValidationAcceptsLoopbackVariants(t *testing.T) {
	for _, listen := range []string{"127.0.0.1:23234", "[::1]:23234", "localhost:23234"} {
		base := strings.Replace(defaultConfigTOML,
			"ssh_enabled = false", "ssh_enabled = true", 1)
		dir := writeConfigDir(t, strings.Replace(base,
			`ssh_listen = "127.0.0.1:23234"`, `ssh_listen = "`+listen+`"`, 1))
		if _, err := Load(dir); err != nil {
			t.Fatalf("loopback listen %s rejected: %v", listen, err)
		}
	}
}

func TestValidationRejectsBadValues(t *testing.T) {
	dir := writeConfigDir(t, strings.Replace(defaultConfigTOML,
		"max_requests_per_second = 50.0", "max_requests_per_second = 200.0", 1))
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

func TestValidationRejectsNonPositiveMapAndBlobCaps(t *testing.T) {
	tests := []struct {
		name string
		old  string
		new  string
		want string
	}{
		{
			name: "map cap zero",
			old:  "source_map_body_max_bytes = 67108864",
			new:  "source_map_body_max_bytes = 0",
			want: "source_map_body_max_bytes",
		},
		{
			name: "blob cap negative",
			old:  "max_blob_bytes_per_target = 4294967296",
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

func TestValidationRejectsBadEnumValues(t *testing.T) {
	tests := []struct {
		from string
		to   string
		want string
	}{
		{`baseline_probes = 3`, `baseline_probes = 1`, "at least 2"},
		{`burst = 20`, `burst = 99`, "exceeds the ceiling"},
		{
			"max_requests_per_second = 50.0\nburst = 20",
			"max_requests_per_second = 99.0\nburst = 20",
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

func TestValidationRejectsBadRenderValues(t *testing.T) {
	tests := []struct {
		name string
		from string
		to   string
		want string
	}{
		{
			name: "zero timeout",
			from: "# Per-render wall-clock budget for navigation and settling.\ntimeout_seconds = 600.0",
			to:   "# Per-render wall-clock budget for navigation and settling.\ntimeout_seconds = 0.0",
			want: "render.timeout_seconds",
		},
		{
			name: "zero render budget",
			from: "max_renders_per_host = 50",
			to:   "max_renders_per_host = 0",
			want: "render.max_renders_per_host",
		},
		{
			name: "zero concurrency",
			from: "max_concurrent = 16",
			to:   "max_concurrent = 0",
			want: "render.max_concurrent",
		},
		{
			name: "zero request budget",
			from: "max_requests_per_render = 500",
			to:   "max_requests_per_render = 0",
			want: "render.max_requests_per_render",
		},
		{
			name: "zero body cap",
			from: "body_bytes_cap = 67108864",
			to:   "body_bytes_cap = 0",
			want: "render.body_bytes_cap",
		},
		{
			name: "timeout ceiling",
			from: "# Per-render wall-clock budget for navigation and settling.\ntimeout_seconds = 600.0",
			to:   "# Per-render wall-clock budget for navigation and settling.\ntimeout_seconds = 601.0",
			want: "render.timeout_seconds exceeds",
		},
		{
			name: "concurrency ceiling",
			from: "max_concurrent = 16",
			to:   "max_concurrent = 17",
			want: "render.max_concurrent exceeds",
		},
		{
			name: "request budget ceiling",
			from: "max_requests_per_render = 500",
			to:   "max_requests_per_render = 501",
			want: "render.max_requests_per_render exceeds",
		},
		{
			name: "body cap ceiling",
			from: "body_bytes_cap = 67108864",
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
	themesDir := ThemesDir(dir)
	if err := os.MkdirAll(themesDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(themesDir, "default.toml"), []byte(defaultThemeTOML), 0o644); err != nil {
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
	if paths.DataDir != filepath.Dir(paths.TargetsDir) || paths.DataDir != filepath.Dir(paths.CacheDir) {
		t.Fatalf("data dir %s does not own targets %s and cache %s", paths.DataDir, paths.TargetsDir, paths.CacheDir)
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
		DataDir:       t.TempDir(),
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
		DataDir:       t.TempDir(),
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
		{"nan", "max_requests_per_second = 50.0", "max_requests_per_second = nan"},
		{"positive inf", "max_requests_per_second = 50.0", "max_requests_per_second = inf"},
		{"negative inf", "max_requests_per_second = 50.0", "max_requests_per_second = -inf"},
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

func TestValidateRejectsPerIPConcurrencyAboveCeiling(t *testing.T) {
	dir := writeConfigDir(t, strings.Replace(defaultConfigTOML,
		"max_concurrent_per_ip = 8", "max_concurrent_per_ip = 9", 1))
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
