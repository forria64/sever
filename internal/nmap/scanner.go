package nmap

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"sort"
	"strings"
	"sync"
	"time"

	nmaplib "github.com/Ullaakut/nmap/v4"
)

// nseScripts are the three pinned NSE scripts (hardcoded law).
var nseScripts = []string{"ssl-cert", "http-title", "http-server-header"}

// hostTimeoutShare is the fraction of the wall-clock budget each host
// gets (hardcoded law).
const hostTimeoutShare = 0.9

// scanTimeoutFallback is the per-scan budget when none is configured.
const scanTimeoutFallback = 300 * time.Second

// maxSANHostnames caps the ssl-cert SAN pivot list (hardcoded law).
const maxSANHostnames = 50

// BinaryScanner is the production Scanner: it wraps the system nmap
// binary through Ullaakut/nmap/v4 (version light, three NSE scripts,
// host timeout, XML parsed by the wrapper). The binary is an optional
// system dependency: missing means the lane skips loudly.
//
// Mode resolution: "auto" probes SYN privilege once in Available and
// resolves to syn or connect before any scan runs. The per-scan
// fallback cannot do this reliably - the wrapper's finalizeRun
// discards its parsed ErrRequiresRoot whenever the process exit code
// is nonzero, so the auto path string-matches nmap's privilege
// diagnostics as a second line of defense.
type BinaryScanner struct {
	// BinaryPath overrides PATH lookup; empty means "nmap".
	BinaryPath string
	// Timeout is the per-scan wall clock budget.
	Timeout time.Duration
	// ScanMode: ScanModeAuto (SYN with connect fallback), ScanModeSyn,
	// or ScanModeConnect (forced modes never fall back).
	ScanMode ScanMode
	mu       sync.Mutex
	// availOK and availDetail cache a successful binary probe so
	// repeated Available calls do not re-run nmap --version or the SYN
	// privilege probe.
	availOK     bool
	availDetail string
	// synCapable caches the privilege probe result: true means SYN
	// scans work in this environment. Zero value means unprobed.
	synCapable bool
	synProbed  bool
}

// ScanMode is the scan type; raw string literals are easy to mistype
// at the config boundary.
type ScanMode string

const (
	ScanModeAuto    ScanMode = "auto"
	ScanModeSyn     ScanMode = "syn"
	ScanModeConnect ScanMode = "connect"
)

// NewScanner builds the production scanner.
func NewScanner(binaryPath string, timeout time.Duration, scanMode string) *BinaryScanner {
	if timeout <= 0 {
		timeout = scanTimeoutFallback
	}
	if scanMode == "" {
		scanMode = string(ScanModeAuto)
	}
	return &BinaryScanner{BinaryPath: binaryPath, Timeout: timeout, ScanMode: ScanMode(scanMode)}
}

// Available reports whether the nmap binary is usable, and for auto
// mode resolves the scan mode up front by probing SYN privilege
// against loopback. The probe result is cached on the scanner.
func (s *BinaryScanner) Available(ctx context.Context) (bool, string) {
	s.mu.Lock()
	if s.availOK {
		detail := s.availDetail
		s.mu.Unlock()
		return true, detail
	}
	s.mu.Unlock()
	ok, detail := s.probeAvailable(ctx)
	if ok {
		s.mu.Lock()
		s.availOK = true
		s.availDetail = detail
		s.mu.Unlock()
	}
	return ok, detail
}

func (s *BinaryScanner) probeAvailable(ctx context.Context) (bool, string) {
	path := s.BinaryPath
	if path == "" {
		path = "nmap"
	}
	lookup, err := lookPath(path)
	if err != nil {
		return false, fmt.Sprintf("%s not found in PATH", path)
	}
	probeCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	output, err := execVersion(probeCtx, lookup)
	if err != nil {
		return false, fmt.Sprintf("nmap --version failed: %v", err)
	}
	if !strings.Contains(strings.ToLower(output), "nmap") {
		return false, "binary does not report nmap"
	}
	if s.ScanMode == ScanModeAuto {
		capable := probeSYN(ctx, lookup)
		s.mu.Lock()
		s.synCapable = capable
		s.synProbed = true
		s.mu.Unlock()
	}
	return true, lookup
}

// probeSYN runs a minimal SYN scan against loopback and reports
// whether the environment permits it. One datagram port, five second
// budget: the only question is privilege, not reachability.
func probeSYN(ctx context.Context, path string) bool {
	probeCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	output, err := exec.CommandContext(probeCtx, path,
		"-sS", "-Pn", "-p", "9", "--host-timeout", "5s", "127.0.0.1",
	).CombinedOutput()
	if err != nil {
		// Exit nonzero with the privilege diagnostic means no SYN.
		return !strings.Contains(strings.ToLower(string(output)),
			"requires root privileges")
	}
	return true
}

// lookPath resolves the binary path.
func lookPath(path string) (string, error) {
	if strings.ContainsRune(path, '/') {
		return path, nil
	}
	return exec.LookPath(path)
}

// execVersion probes the binary with --version.
func execVersion(ctx context.Context, path string) (string, error) {
	output, err := exec.CommandContext(ctx, path, "--version").CombinedOutput()
	return string(output), err
}

// Scan runs one host scan with the pinned port set plus extras,
// preferring SYN when the mode resolves to it, falling back to connect
// mode once on the privilege error. The target is validated as an
// address at this boundary: nmap reads a leading - as an option, so a
// malformed IP field would inject scanner flags (argument arrays stop
// shell injection, not option injection).
func (s *BinaryScanner) Scan(ctx context.Context, ip string, ports []int) ([]PortRecord, error) {
	if _, parseErr := netip.ParseAddr(ip); parseErr != nil {
		return nil, fmt.Errorf("invalid scan target %q: %w", ip, parseErr)
	}
	scanCtx, cancel := context.WithTimeout(ctx, s.Timeout)
	defer cancel()

	switch s.ScanMode {
	case ScanModeSyn:
		return s.runMode(scanCtx, ip, ports, true)
	case ScanModeConnect:
		return s.runMode(scanCtx, ip, ports, false)
	default: // auto: use the probed privilege capability, with the
		// string-matched fallback as belt and braces.
		s.mu.Lock()
		probed, capable := s.synProbed, s.synCapable
		s.mu.Unlock()
		if probed && !capable {
			return s.runMode(scanCtx, ip, ports, false)
		}
		records, err := s.runMode(scanCtx, ip, ports, true)
		if err == nil {
			return records, nil
		}
		if !isPrivilegeFailure(err) {
			return nil, err
		}
		return s.runMode(scanCtx, ip, ports, false)
	}
}

func (s *BinaryScanner) runMode(ctx context.Context, ip string, ports []int, syn bool) ([]PortRecord, error) {
	options := []nmaplib.Option{
		nmaplib.WithTargets(ip),
		nmaplib.WithSkipHostDiscovery(),
		nmaplib.WithServiceInfo(),
		nmaplib.WithVersionLight(),
		nmaplib.WithScripts(nseScripts...),
		nmaplib.WithPorts(portSpec(ports)),
		nmaplib.WithHostTimeout(hostTimeoutBudget(s.Timeout)),
	}
	if syn {
		options = append(options, nmaplib.WithSYNScan())
	} else {
		options = append(options, nmaplib.WithConnectScan())
	}
	if s.BinaryPath != "" {
		options = append(options, nmaplib.WithBinaryPath(s.BinaryPath))
	}

	scanner, err := nmaplib.NewScanner(options...)
	if err != nil {
		return nil, fmt.Errorf("creating nmap scanner: %w", err)
	}
	result, err := scanner.Run(ctx)
	if err != nil {
		if ctx.Err() != nil {
			return nil, fmt.Errorf("nmap scan aborted: the deadline tripped")
		}
		// nmap's own diagnosis lands on stderr; the wrapper collects
		// the lines into Run warnings even when the run errored.
		if result != nil {
			if warnings := result.Warnings(); len(warnings) > 0 {
				return nil, fmt.Errorf("nmap scan failed: %w: %s",
					err, strings.Join(warnings, "; "))
			}
		}
		return nil, fmt.Errorf("nmap scan failed: %w", err)
	}
	return convertRun(result, ip), nil
}

// portSpec renders the port list as nmap's comma form.
func portSpec(ports []int) string {
	parts := make([]string, 0, len(ports))
	for _, port := range ports {
		parts = append(parts, fmt.Sprintf("%d", port))
	}
	return strings.Join(parts, ",")
}

// hostTimeoutBudget derives the per-host timeout: 90% of the wall
// clock budget, floor 1s.
func hostTimeoutBudget(budget time.Duration) time.Duration {
	host := time.Duration(float64(budget) * hostTimeoutShare)
	host -= host % time.Millisecond
	if host < time.Second {
		host = time.Second
	}
	return host
}

// isPrivilegeFailure matches both the wrapper's typed sentinel and the
// raw nmap stderr diagnostic. The wrapper discards its parsed
// ErrRequiresRoot whenever the process exits nonzero (finalizeRun
// returns the exit error instead), so the string match is the reliable
// signal in practice.
func isPrivilegeFailure(err error) bool {
	if errors.Is(err, nmaplib.ErrRequiresRoot) {
		return true
	}
	return strings.Contains(strings.ToLower(err.Error()), "requires root privileges")
}

// convertRun maps the wrapper's parsed run into port records, attaching
// ssl-cert SAN hostnames (they re-enter the pipeline at the gate).
func convertRun(result *nmaplib.Run, ip string) []PortRecord {
	var records []PortRecord
	for _, host := range result.Hosts {
		hostIP := ip
		if len(host.Addresses) > 0 {
			hostIP = host.Addresses[0].Addr
		}
		for _, port := range host.Ports {
			record := PortRecord{
				IP:      hostIP,
				Port:    int(port.ID),
				Proto:   port.Protocol,
				State:   string(port.Status()),
				Service: port.Service.Name,
				Product: port.Service.Product,
				Version: port.Service.Version,
			}
			for _, script := range port.Scripts {
				if script.ID != "ssl-cert" {
					continue
				}
				record.Hostnames = sanHostnames(script.Output)
			}
			records = append(records, record)
		}
	}
	sort.Slice(records, func(i, j int) bool {
		if records[i].IP != records[j].IP {
			return records[i].IP < records[j].IP
		}
		return records[i].Port < records[j].Port
	})
	return records
}

// sanHostnames extracts the DNS: entries from one ssl-cert output.
func sanHostnames(output string) []string {
	var names []string
	seen := map[string]bool{}
	for _, token := range strings.Split(output, "DNS:") {
		token = strings.TrimSpace(token)
		if token == "" {
			continue
		}
		end := len(token)
		for i, r := range token {
			if !isSANChar(r) {
				end = i
				break
			}
		}
		name := token[:end]
		if name == "" || seen[name] {
			continue
		}
		seen[name] = true
		names = append(names, name)
		if len(names) >= maxSANHostnames {
			break
		}
	}
	sort.Strings(names)
	return names
}

func isSANChar(r rune) bool {
	return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' ||
		r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.' ||
		r == '*'
}
