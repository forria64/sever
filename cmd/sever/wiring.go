package main

import (
	"time"

	"github.com/forria/sever/internal/config"
	"github.com/forria/sever/internal/nmap"
)

// nmapScanner builds the production scanner; nil means the lane is
// disabled. The binary check happens at lane runtime (the wrapper
// probes it there and the lane skips loudly).
func nmapScanner(cfg *config.Config) nmap.Scanner {
	if !cfg.Nmap.Enabled {
		return nil
	}
	timeout := time.Duration(cfg.Nmap.TimeoutSeconds * float64(time.Second))
	return nmap.NewScanner(cfg.Nmap.BinaryPath, timeout, string(cfg.Nmap.ScanType))
}

// secondsToDuration converts float seconds to a duration.
func secondsToDuration(seconds float64) time.Duration {
	return time.Duration(seconds * float64(time.Second))
}
