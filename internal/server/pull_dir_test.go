package server

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPullBundlesResolvesSymlinkedAncestor(t *testing.T) {
	h := newHarness(t)
	seedPullAssets(t, h.st)
	root := t.TempDir()
	realDir := filepath.Join(root, "real")
	if err := os.MkdirAll(realDir, 0o750); err != nil {
		t.Fatal(err)
	}
	linkDir := filepath.Join(root, "link")
	if err := os.Symlink(realDir, linkDir); err != nil {
		t.Fatal(err)
	}
	res, out, err := h.server.pullBundles(t.Context(), nil, pullBundlesInput{
		Domain: "example.com", Dir: filepath.Join(linkDir, "pulled"),
	})
	if err != nil || res != nil {
		t.Fatalf("pullBundles = %v, %v", res, err)
	}
	if out.Bundles != 1 || out.Maps != 1 {
		t.Fatalf("pull output = %+v", out)
	}
	resolvedRoot, err := filepath.EvalSymlinks(realDir)
	if err != nil {
		t.Fatal(err)
	}
	wantDir := filepath.Join(resolvedRoot, "pulled")
	if out.Dir != wantDir {
		t.Fatalf("output dir = %q, want resolved %q", out.Dir, wantDir)
	}
	manifest := readManifest(t, wantDir)
	if len(manifest.Files) != 2 {
		t.Fatalf("manifest = %+v", manifest)
	}
}

func TestPullBundlesRefusesSymlinkTargetDir(t *testing.T) {
	h := newHarness(t)
	seedPullAssets(t, h.st)
	root := t.TempDir()
	realDir := filepath.Join(root, "real")
	if err := os.MkdirAll(realDir, 0o750); err != nil {
		t.Fatal(err)
	}
	linkDir := filepath.Join(root, "link")
	if err := os.Symlink(realDir, linkDir); err != nil {
		t.Fatal(err)
	}
	res, _, err := h.server.pullBundles(t.Context(), nil, pullBundlesInput{
		Domain: "example.com", Dir: linkDir,
	})
	if err != nil {
		t.Fatal(err)
	}
	outcome := decodeOutcome(t, res)
	if outcome == nil || outcome.Status != StatusRefused || outcome.Reason != ReasonInvalidDir {
		t.Fatalf("symlink dir outcome = %+v, want refused/%s", outcome, ReasonInvalidDir)
	}
	if !strings.Contains(outcome.Message, "symlink") {
		t.Fatalf("symlink refusal message = %q", outcome.Message)
	}
	entries, err := os.ReadDir(realDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("symlink target written: %v", entries)
	}
}

func TestPullBundlesRefusesFileOutputPathAndFileComponent(t *testing.T) {
	h := newHarness(t)
	seedPullAssets(t, h.st)
	root := t.TempDir()
	filePath := filepath.Join(root, "not-a-dir")
	if err := os.WriteFile(filePath, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{filePath, filepath.Join(filePath, "child")} {
		res, _, err := h.server.pullBundles(t.Context(), nil, pullBundlesInput{
			Domain: "example.com", Dir: dir,
		})
		if err != nil {
			t.Fatal(err)
		}
		outcome := decodeOutcome(t, res)
		if outcome == nil || outcome.Status != StatusRefused || outcome.Reason != ReasonInvalidDir {
			t.Fatalf("dir %q outcome = %+v, want refused/%s", dir, outcome, ReasonInvalidDir)
		}
	}
}
