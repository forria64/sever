// Command sever runs the recon MCP server over stdio.
//
// Startup: resolve paths, rewrite the binary-owned base layer on disk,
// load and validate the config, compile the signature sets, run restart
// recovery, wire the stage composition, then serve the eight MCP tools
// until the client disconnects.
package main

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/forria64/sever/internal/cidrs"
	"github.com/forria64/sever/internal/config"
	"github.com/forria64/sever/internal/cve"
	"github.com/forria64/sever/internal/fetch"
	"github.com/forria64/sever/internal/jobs"
	"github.com/forria64/sever/internal/scout"
	"github.com/forria64/sever/internal/server"
	"github.com/forria64/sever/internal/signatures"
	"github.com/forria64/sever/internal/store"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "sever: %v\n", err)
		os.Exit(1)
	}
}

// toSeedFiles converts the embedded signature base files into the
// config package's seed-file shape; the composition root is the only
// place the two packages meet.
func toSeedFiles(base []signatures.BaseFile) []config.SeedFile {
	files := make([]config.SeedFile, len(base))
	for i, file := range base {
		files[i] = config.SeedFile{Name: file.Name, Content: file.Content}
	}
	return files
}

func run() error {
	// Operational logs go to stderr: stdout belongs to the MCP
	// JSON-RPC stream once serving starts.
	logger := slog.New(slog.NewJSONHandler(os.Stderr, nil))

	paths, err := config.ResolvePaths()
	if err != nil {
		return err
	}
	baseFiles, err := signatures.BaseFiles()
	if err != nil {
		return err
	}
	if err := config.Seed(paths, toSeedFiles(baseFiles)); err != nil {
		return err
	}
	cfg, err := config.Load(paths.ConfigDir)
	if err != nil {
		return err
	}
	sets, err := signatures.Load(
		filepath.Join(paths.SignaturesDir, "base"), paths.SignaturesDir, os.Stderr)
	if err != nil {
		return err
	}

	targetStore, err := store.New(paths.TargetsDir)
	if err != nil {
		return err
	}

	// Identity headers: the operator-configured researcher
	// identification rides in-scope traffic only. The predicate is the
	// register of live target apexes the manager maintains per run;
	// third-party fetch paths (cve, ip, cidrs, scout sources) either
	// bypass the client's Get* sites or fail the apex check.
	targetApexes := fetch.NewTargetSet()

	// One stdio fetch client for every stage: same-host redirects
	// followed, cross-host recorded, self-redirects surface the
	// sentinel the pulse classification keys on.
	headers := make([]fetch.Header, 0, len(cfg.Identity.Headers))
	for _, header := range cfg.Identity.Headers {
		headers = append(headers, fetch.Header{Name: header.Name, Value: header.Value})
	}
	client := fetch.New(fetch.Config{
		UserAgent:           userAgent,
		Timeout:             secondsToDuration(cfg.Fetch.TimeoutSeconds),
		MaxBodyBytes:        cfg.Fetch.MaxBodyBytes,
		MaxRedirectHops:     cfg.Fetch.MaxRedirectHops,
		Headers:             headers,
		HeaderHostPredicate: targetApexes.CoversHost,
	})

	// Dynamic proxy CIDR feeds: an adapter over the shared fetch
	// client, cached under the data dir. Feed bodies are megabytes
	// (AWS ip-ranges.json is ~2MB), so the cap here is a dedicated
	// constant, not the page-body default. Fetch failures are
	// fail-soft inside the fetcher; the static attribution CIDRs stay
	// the fallback.
	cidrFetcher := &cidrs.Fetcher{CacheDir: paths.CacheDir}
	cidrFetcher.HTTP = cidrs.ClientFunc(func(ctx context.Context, rawURL string) ([]byte, error) {
		result, err := client.GetWithCap(ctx, rawURL, cidrFeedMaxBodyBytes)
		if err != nil {
			return nil, err
		}
		if result.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("feed %s: status %d", rawURL, result.StatusCode)
		}
		return result.Body, nil
	})

	resolver := &scout.DNSResolver{Upstream: cfg.DNS.Upstream}
	scanner := nmapScanner(cfg)
	passer := &cve.Passer{
		HTTP:          client.HTTP,
		NVDPace:       secondsToDuration(cfg.CVE.NVDPaceSeconds),
		NVDTimeout:    secondsToDuration(cfg.Fetch.TimeoutSeconds),
		EPSSBatchSize: cfg.CVE.EPSSBatchSize,
		UserAgent:     userAgent,
		Synonyms:      sets.ProductSynonyms,
	}

	manager := jobs.NewManager(targetStore, cfg, logger)
	manager.TargetApexes = targetApexes
	if err := manager.Recover(); err != nil {
		return fmt.Errorf("restart recovery: %w", err)
	}

	runner := &jobs.StageRunner{Deps: jobs.StageDeps{
		Config:   cfg,
		Sigs:     sets,
		Fetch:    client,
		Logger:   logger,
		Resolver: resolver,
		Scanner:  scanner,
		Passer:   passer,
		CIDRs:    cidrFetcher,
		Render:   renderFactory(cfg, client, userAgent),
	}}

	mcpServer := mcp.NewServer(
		&mcp.Implementation{Name: "sever", Version: version}, nil)
	serverInstance := &server.Server{
		Manager: manager,
		Store:   targetStore,
		Config:  cfg,
		Logger:  logger,
		Runner:  runner,
	}
	serverInstance.Register(mcpServer)

	logger.Info("sever ready", "targets_dir", paths.TargetsDir)
	// Graceful shutdown: the run context cancels when the stdio stream
	// ends, and every active background run stops and keeps its partial
	// data before the process exits - the next start's Recover() then
	// only marks the interrupted runs, it never finds live writers.
	runCtx, stopRuns := context.WithCancel(context.Background())
	defer stopRuns()
	defer manager.CancelAll()
	return mcpServer.Run(runCtx, &mcp.StdioTransport{})
}

// version is the reported server version.
const version = "8.0.0"

// userAgent composes the version constant so a bump cannot drift.
const userAgent = "github.com/forria64/sever/" + version + " (recon-target-only)"

// cidrFeedMaxBodyBytes caps one CIDR feed download. AWS's published
// ip-ranges.json runs a few megabytes; 16MiB leaves headroom without
// being unbounded.
const cidrFeedMaxBodyBytes = 16 << 20
