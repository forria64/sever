// Command sever runs the recon MCP server and terminal evidence browser.
//
// Startup: resolve paths, rewrite the binary-owned base layer on disk,
// load and validate the config, then run configured services or the
// requested subcommand.
package main

import (
	"fmt"
	"io"
	"log/slog"
	"os"

	"github.com/forria64/sever/internal/config"
	"github.com/forria64/sever/internal/signatures"
	"github.com/forria64/sever/internal/store"
)

const usageText = "usage: sever [tui|help]\n\n" +
	"  sever       run enabled services from config (MCP stdio and TUI SSH)\n" +
	"  sever tui   run the local terminal evidence browser\n" +
	"  sever help  show this help (-h and --help are aliases)\n"

type bootstrapped struct {
	paths       config.Paths
	cfg         *config.Config
	targetStore *store.Store
}

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	slog.SetDefault(logger)
	if err := run(os.Args[1:], logger); err != nil {
		fmt.Fprintf(os.Stderr, "sever: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string, logger *slog.Logger) error {
	return runWithOutput(args, os.Stdout, logger)
}

func runWithOutput(args []string, stdout io.Writer, logger *slog.Logger) error {
	if len(args) == 0 {
		return runServices(logger)
	}
	switch args[0] {
	case "tui":
		if len(args[1:]) > 0 {
			return fmt.Errorf("tui takes no arguments\n%s", usageText)
		}
		return runLocalTUI(logger)
	case "help", "-h", "--help":
		if len(args[1:]) > 0 {
			return fmt.Errorf("help takes no arguments\n%s", usageText)
		}
		if _, err := fmt.Fprint(stdout, usageText); err != nil {
			return err
		}
		return nil
	default:
		return fmt.Errorf("unknown command %q\n%s", args[0], usageText)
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

func loadConfig() (*bootstrapped, error) {
	paths, err := config.ResolvePaths()
	if err != nil {
		return nil, err
	}
	baseFiles, err := signatures.BaseFiles()
	if err != nil {
		return nil, err
	}
	if err := config.Seed(paths, toSeedFiles(baseFiles)); err != nil {
		return nil, err
	}
	cfg, err := config.Load(paths.ConfigDir)
	if err != nil {
		return nil, err
	}
	return &bootstrapped{paths: paths, cfg: cfg}, nil
}

func openTargetStore(boot *bootstrapped) error {
	targetStore, err := store.New(boot.paths.TargetsDir)
	if err != nil {
		return err
	}
	if err := targetStore.SetLogLimits(store.LogLimits{
		MaxEntryBytes:      boot.cfg.Logs.MaxEntryBytes,
		MaxAgentEventChars: boot.cfg.Logs.MaxEventChars,
		MaxRefs:            boot.cfg.Logs.MaxRefs,
		MaxRefBytes:        boot.cfg.Logs.MaxRefBytes,
	}); err != nil {
		return err
	}
	boot.targetStore = targetStore
	return nil
}

func bootstrap() (*bootstrapped, error) {
	boot, err := loadConfig()
	if err != nil {
		return nil, err
	}
	if err := openTargetStore(boot); err != nil {
		return nil, err
	}
	return boot, nil
}

// version is the reported server version.
const version = "11.0.0"

// userAgent composes the version constant so a bump cannot drift.
const userAgent = "github.com/forria64/sever/" + version + " (recon-target-only)"
