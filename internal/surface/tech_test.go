package surface

import (
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/forria/sever/internal/signatures"
)

func writeSignaturesDir(t *testing.T, toml string) string {
	t.Helper()
	dir := t.TempDir()
	baseDir := filepath.Join(dir, "base")
	if err := os.MkdirAll(baseDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(baseDir, "tech-regex.toml"), []byte(toml), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

func setsForTechTest(t *testing.T) *signatures.Sets {
	t.Helper()
	dir := writeSignaturesDir(t, `
schema_version = 1

[[tech_regex]]
name = "autobahn-python"
source = "body"
mode = "all"
pattern = [{ regex = '<h1>autobahnpython([ 0-9.]+)</h1>', gate = "<h1>autobahnpython" }]

[[tech_regex]]
name = "caobox-cms"
source = "body"
mode = "any"
pattern = [{ regex = 'caobox|caobox\s+(v[0-9.]+)|<title>caobox cms', gate = "<title>caobox cms" }]

[[tech_regex]]
name = "samplecms"
source = "body"
mode = "any"
product = "sample_cms"
pattern = [{ regex = 'x-sample: (\d+\.\d+\.\d+)', gate = "x-sample:" }]

[[tech_regex]]
name = "apache"
source = "header"
mode = "all"
pattern = [{ regex = "apache+", gate = "server:" }]
`)
	sets, err := signatures.Load(filepath.Join(dir, "base"), dir, io.Discard)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	return sets
}

func TestDetectTechEmitsVersions(t *testing.T) {
	sets := setsForTechTest(t)

	body := []byte(`<html><h1>autobahnpython 1.2.3</h1></html>`)
	hits := detectTech(body, nil, sets, 40)
	label := findHit(hits, "autobahn-python")
	if label == nil {
		t.Fatalf("autobahn label missing: %+v", hits)
	}
	if label.Version != "1.2.3" || label.Product != "autobahn-python" {
		t.Fatalf("wrong version decomposition: %+v", label)
	}

	// Alternation order decides which branch's capture surfaces: the
	// title branch sits leftmost and leaves group 1 empty, so the
	// version arrives only where no earlier branch matches first. The
	// corpus entry gates on the bare title branch.
	body = []byte(`<html>caobox v2.1<title>caobox cms</title></html>`)
	hits = detectTech(body, nil, sets, 40)
	label = findHit(hits, "caobox-cms")
	if label == nil {
		t.Fatalf("caobox label missing: %+v", hits)
	}
	if label.Version != "" {
		t.Fatalf("leftmost title branch leaves group 1 empty: %+v", label)
	}
	body = []byte(`<html><title>caobox cms</title> plain page</html>`)
	hits = detectTech(body, nil, sets, 40)
	label = findHit(hits, "caobox-cms")
	if label == nil || label.Version != "" {
		t.Fatalf("bare-branch match must keep the version empty: %+v", label)
	}

	// Inline product wins over the normalizer. The body is lowercased
	// before matching, so the pattern's gate carries the lowercase
	// shape and the capture still yields the full version.
	body = []byte(`x-sample: 4.2.7`)
	hits = detectTech(body, nil, sets, 40)
	label = findHit(hits, "samplecms")
	if label == nil || label.Product != "sample_cms" || label.Version != "4.2.7" {
		t.Fatalf("inline product decomposition: %+v", label)
	}
}

func TestDetectTechHeaderSource(t *testing.T) {
	sets := setsForTechTest(t)
	hits := detectTech(nil, []string{"Server: Apache"}, sets, 40)
	if label := findHit(hits, "apache"); label == nil {
		t.Fatalf("header label missing: %+v", hits)
	} else if label.Version != "" {
		t.Fatalf("versionless header entry captured %q", label.Version)
	}
}

func TestDetectTechModeAllCountsBareMatches(t *testing.T) {
	sets := setsForTechTest(t)
	// autobahn-python is ModeAll with one pattern: a match without a
	// usable version (only spaces captured) still satisfies the mode.
	body := []byte(`<html><h1>autobahnpython  </h1></html>`)
	hits := detectTech(body, nil, sets, 40)
	if label := findHit(hits, "autobahn-python"); label == nil {
		t.Fatalf("ModeAll bare match must still label: %+v", hits)
	}
}

func findHit(hits []TechHit, label string) *TechHit {
	for i := range hits {
		if hits[i].Label == label {
			return &hits[i]
		}
	}
	return nil
}
