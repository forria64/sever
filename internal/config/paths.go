package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Paths holds every location sever reads from or writes to.
type Paths struct {
	// ConfigDir is the config tree root: the binary-owned
	// default.toml plus operator *.toml files directly under it.
	ConfigDir string
	// SignaturesDir holds the binary-owned base/ subdirectory plus
	// operator overlay *.toml files directly under it.
	SignaturesDir string
	// TargetsDir holds one SQLite database per target domain.
	TargetsDir string
	// CacheDir holds the dynamic CIDR feed caches.
	CacheDir string
	// DataDir holds machine-local target state outside the target and
	// cache trees, including the default SSH host key.
	DataDir string
}

// SeedFile is one binary-owned base file the composition root hands to
// Seed for materialization under SignaturesDir/base.
type SeedFile struct {
	Name    string
	Content []byte
}

// ResolvePaths computes the five locations from the platform defaults
// and the SEVER_CONFIG override, which relocates the whole config tree
// (config directory plus signatures directory) as a unit. Nothing is
// created here; Seed does that.
func ResolvePaths() (Paths, error) {
	configDir, err := os.UserConfigDir()
	if err != nil {
		return Paths{}, fmt.Errorf("resolving config dir: %w", err)
	}
	severConfigDir := filepath.Join(configDir, "sever")
	if override := os.Getenv("SEVER_CONFIG"); override != "" {
		severConfigDir = override
	}

	dataDir, err := userDataDir()
	if err != nil {
		return Paths{}, fmt.Errorf("resolving data dir: %w", err)
	}

	severDataDir := filepath.Join(dataDir, "sever")
	paths := Paths{
		ConfigDir:     filepath.Join(severConfigDir, "config"),
		SignaturesDir: filepath.Join(severConfigDir, "signatures"),
		TargetsDir:    filepath.Join(severDataDir, "targets"),
		CacheDir:      filepath.Join(severDataDir, "cidrs"),
		DataDir:       severDataDir,
	}
	return paths, nil
}

// userDataDir mirrors the XDG data-home resolution Go's UserConfigDir
// applies to config-home: XDG_DATA_HOME when set, else ~/.local/share.
func userDataDir() (string, error) {
	if dataHome := os.Getenv("XDG_DATA_HOME"); dataHome != "" {
		return dataHome, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolving home dir: %w", err)
	}
	return filepath.Join(home, ".local", "share"), nil
}

// Seed materializes the binary-owned base layer on disk, unconditionally,
// every startup: the embedded config template into
// <ConfigDir>/default.toml and every signature base file into
// <SignaturesDir>/base/<name>. Operator files, meaning anything outside
// base/ and the config default.toml itself, are never touched. A stale
// base-side *.toml the embedded set no longer carries is removed, plus
// temp-file leftovers, so a package update cannot leave a phantom base
// file behind.
//
// Writes are atomic: the content lands in a temp file next to the
// target, which is then renamed over it, so a concurrent reader never
// observes a torn base file.
func Seed(paths Paths, signatureBase []SeedFile) error {
	baseDir := filepath.Join(paths.SignaturesDir, "base")
	themesDir := ThemesDir(paths.ConfigDir)
	dirs := []string{
		paths.ConfigDir, themesDir, paths.SignaturesDir, baseDir,
		paths.TargetsDir, paths.CacheDir, paths.DataDir,
	}
	for _, dir := range dirs {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("creating %s: %w", dir, err)
		}
	}

	if err := writeBase(filepath.Join(paths.ConfigDir, "default.toml"), []byte(defaultConfigTOML)); err != nil {
		return err
	}
	if err := writeBase(filepath.Join(themesDir, "default.toml"), []byte(defaultThemeTOML)); err != nil {
		return err
	}
	for _, file := range signatureBase {
		if err := writeBase(filepath.Join(baseDir, file.Name), file.Content); err != nil {
			return err
		}
	}
	return reconcileBase(baseDir, signatureBase)
}

// writeBase replaces the file at path with content atomically.
func writeBase(path string, content []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, content, 0o644); err != nil {
		return fmt.Errorf("seeding %s: %w", path, err)
	}
	if err := os.Rename(tmp, path); err != nil {
		if rmErr := os.Remove(tmp); rmErr != nil {
			return fmt.Errorf("replacing %s: %w (removing the temp file also failed: %v)", path, err, rmErr)
		}
		return fmt.Errorf("replacing %s: %w", path, err)
	}
	return nil
}

// reconcileBase removes files in the base directory that the embedded
// set no longer carries, plus temp-file leftovers from an interrupted
// startup.
func reconcileBase(baseDir string, signatureBase []SeedFile) error {
	kept := make(map[string]bool, len(signatureBase))
	for _, file := range signatureBase {
		kept[file.Name] = true
	}
	entries, err := os.ReadDir(baseDir)
	if err != nil {
		return fmt.Errorf("reading %s: %w", baseDir, err)
	}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		stale := strings.HasSuffix(name, ".tmp") || (filepath.Ext(name) == ".toml" && !kept[name])
		if !stale {
			continue
		}
		if err := os.Remove(filepath.Join(baseDir, name)); err != nil {
			return fmt.Errorf("removing stale base file %s: %w", name, err)
		}
	}
	return nil
}
