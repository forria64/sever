package main

import (
	"time"

	"github.com/forria64/sever/internal/config"
	"github.com/forria64/sever/internal/fetch"
	"github.com/forria64/sever/internal/jobs"
	"github.com/forria64/sever/internal/nmap"
	"github.com/forria64/sever/internal/render"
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

// renderFactory builds the headless render engine factory; nil means
// the lane is disabled. The factory is invoked once per run by the
// surface stage, which owns the engine's Close. Driver and browser
// presence are checked when the factory runs, not here.
func renderFactory(
	cfg *config.Config, client *fetch.Client, userAgent string,
) jobs.RenderFactory {
	if !cfg.Render.Enabled {
		return nil
	}
	return func() (jobs.RenderEngine, error) {
		engine, err := render.New(
			cfg.Render, client, userAgent, cfg.Render.BodyBytesCap,
			cfg.Surface.MaxRequestsPerSecond, cfg.Surface.Burst,
			cfg.Surface.CrawlJitter)
		if err != nil || engine == nil {
			return nil, err
		}
		return engine, nil
	}
}

// secondsToDuration converts float seconds to a duration.
func secondsToDuration(seconds float64) time.Duration {
	return time.Duration(seconds * float64(time.Second))
}
