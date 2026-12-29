package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/forria64/sever/internal/cidrs"
	"github.com/forria64/sever/internal/config"
	"github.com/forria64/sever/internal/cve"
	"github.com/forria64/sever/internal/discovery"
	"github.com/forria64/sever/internal/fetch"
	"github.com/forria64/sever/internal/jobs"
	"github.com/forria64/sever/internal/query"
	"github.com/forria64/sever/internal/server"
	"github.com/forria64/sever/internal/signatures"
)

const cidrFeedMaxBodyBytes = 16 << 20

type service struct {
	name string
	run  func(context.Context) error
}

type mcpRuntime struct {
	manager *jobs.Manager
	run     func(context.Context) error
}

func planServices(cfg *config.Config) (mcpEnabled, sshEnabled bool, err error) {
	mcpEnabled = cfg.MCP.Enabled
	sshEnabled = cfg.TUI.Enabled && cfg.TUI.SSHEnabled
	if !mcpEnabled && !sshEnabled {
		return false, false, errors.New("no services enabled in config")
	}
	return mcpEnabled, sshEnabled, nil
}

func runServices(logger *slog.Logger) error {
	boot, err := loadConfig()
	if err != nil {
		return err
	}
	mcpEnabled, sshEnabled, err := planServices(boot.cfg)
	if err != nil {
		return err
	}
	if err := openTargetStore(boot); err != nil {
		return err
	}

	var (
		manager    *jobs.Manager
		foreground service
		background []service
		mcpCore    *mcpRuntime
		sshService *tuiSSHService
	)
	if mcpEnabled {
		mcpCore, err = buildMCPRuntime(boot, logger)
		if err != nil {
			return err
		}
		manager = mcpCore.manager
		foreground = service{name: "mcp", run: mcpCore.run}
	}
	if sshEnabled {
		var status query.StatusProvider
		if manager != nil {
			status = jobs.QueryStatus{Manager: manager}
		}
		sshService, err = newTUISSHService(boot, logger, status)
		if err != nil {
			return err
		}
		if mcpEnabled {
			background = append(background, service{name: "tui-ssh", run: sshService.run})
		} else {
			foreground = service{name: "tui-ssh", run: sshService.run}
		}
	}
	if foreground.run == nil {
		return errors.New("no foreground service available")
	}

	runCtx, stop := signal.NotifyContext(
		context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var wait sync.WaitGroup
	for _, lane := range background {
		wait.Go(func() {
			if err := lane.run(runCtx); err != nil {
				logger.Warn("background service stopped", "service", lane.name, "error", err)
			}
		})
	}

	logger.Info("sever ready", "targets_dir", boot.paths.TargetsDir,
		"mcp", mcpEnabled, "ssh", sshEnabled)
	runErr := foreground.run(runCtx)
	stop()
	if manager != nil {
		manager.CancelAll()
	}
	wait.Wait()
	if runErr != nil && !errors.Is(runErr, context.Canceled) {
		return fmt.Errorf("running %s: %w", foreground.name, runErr)
	}
	return nil
}

func buildMCPRuntime(boot *bootstrapped, logger *slog.Logger) (*mcpRuntime, error) {
	cfg := boot.cfg
	paths := boot.paths
	sets, err := signatures.Load(
		filepath.Join(paths.SignaturesDir, "base"), paths.SignaturesDir, os.Stderr)
	if err != nil {
		return nil, err
	}

	targetHeaders := fetch.NewTargetSet()
	client := fetch.New(fetch.Config{
		UserAgent:       userAgent,
		Timeout:         secondsToDuration(cfg.Fetch.TimeoutSeconds),
		MaxBodyBytes:    cfg.Fetch.MaxBodyBytes,
		MaxRedirectHops: cfg.Fetch.MaxRedirectHops,
		HeaderProvider:  targetHeaders.HeadersForHost,
		BlockPrivate:    true,
	})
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
	resolver := &discovery.DNSResolver{
		Upstream:     cfg.DNS.Upstream,
		QueryTimeout: secondsToDuration(cfg.Discovery.DNSQueryTimeoutSeconds),
	}
	scanner := nmapScanner(cfg)
	passer := &cve.Passer{
		HTTP:          client.HTTP,
		NVDPace:       secondsToDuration(cfg.CVE.NVDPaceSeconds),
		EPSSPace:      secondsToDuration(cfg.CVE.EPSSPaceSeconds),
		NVDTimeout:    secondsToDuration(cfg.Fetch.TimeoutSeconds),
		EPSSBatchSize: cfg.CVE.EPSSBatchSize,
		UserAgent:     userAgent,
		Logger:        logger,
		Synonyms:      sets.ProductSynonyms,
	}
	manager := jobs.NewManager(boot.targetStore, cfg, logger)
	manager.TargetHeaders = targetHeaders
	if err := manager.Recover(); err != nil {
		return nil, fmt.Errorf("restart recovery: %w", err)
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
		Store:   boot.targetStore,
		Config:  cfg,
		Logger:  logger,
		Runner:  runner,
	}
	serverInstance.Register(mcpServer)
	return &mcpRuntime{
		manager: manager,
		run: func(ctx context.Context) error {
			return mcpServer.Run(ctx, &mcp.StdioTransport{})
		},
	}, nil
}
