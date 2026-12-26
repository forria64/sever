package stagekit

import (
	"context"
	"database/sql"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"github.com/forria64/sever/internal/gate"
	"github.com/forria64/sever/internal/store"
)

func TestFormatSortedCounts(t *testing.T) {
	tests := []struct {
		name   string
		counts map[string]int
		want   string
	}{
		{name: "empty", counts: map[string]int{}, want: ""},
		{name: "sorted keys", counts: map[string]int{"warn": 2, "info": 1, "error": 3}, want: "error=3, info=1, warn=2"},
		{name: "single zero", counts: map[string]int{"ok": 0}, want: "ok=0"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := FormatSortedCounts(test.counts); got != test.want {
				t.Fatalf("FormatSortedCounts(%v) = %q, want %q", test.counts, got, test.want)
			}
		})
	}
}

func TestSplitGateHosts(t *testing.T) {
	decisions := []gate.Decision{
		{Hostname: "shop.example.com", Action: gate.ActionFull},
		{Hostname: "docs.example.com", Action: gate.ActionRecord},
		{Hostname: "api.example.com", Action: gate.ActionFull},
		{Hostname: "shop.example.com", Action: gate.ActionFull},
		{Hostname: "secret.example.com", Action: gate.ActionNothing},
		{Hostname: "out.example.com", Action: gate.ActionOutOfScope},
	}
	got := SplitGateHosts(decisions)
	want := []string{"shop.example.com", "api.example.com"}
	if !slices.Equal(got, want) {
		t.Fatalf("SplitGateHosts = %v, want %v", got, want)
	}
}

func TestDecisionOfHost(t *testing.T) {
	decisions := []gate.Decision{
		{Hostname: "Shop.Example.com", Class: gate.ClassCustomer, Action: gate.ActionFull},
	}
	decision, found := DecisionOfHost("shop.example.com", decisions)
	if !found || decision.Hostname != "Shop.Example.com" ||
		decision.Class != gate.ClassCustomer || decision.Action != gate.ActionFull {
		t.Fatalf("DecisionOfHost found = %+v, %v", decision, found)
	}
	missing, found := DecisionOfHost("other.example.com", decisions)
	if found || missing != (gate.Decision{}) {
		t.Fatalf("DecisionOfHost missing = %+v, %v", missing, found)
	}
}

func TestDropDormant(t *testing.T) {
	hosts := []string{"Shop.Example.com", "dead.example.com", "api.example.com"}
	kept := DropDormant(hosts, map[string]bool{"shop.example.com": true})
	want := []string{"dead.example.com", "api.example.com"}
	if !slices.Equal(kept, want) {
		t.Fatalf("DropDormant = %v, want %v", kept, want)
	}
	if all := DropDormant(hosts, nil); !slices.Equal(all, hosts) {
		t.Fatalf("DropDormant empty map = %v, want %v", all, hosts)
	}
}

func TestHostOfURL(t *testing.T) {
	tests := []struct {
		name string
		raw  string
		want string
	}{
		{name: "with port", raw: "https://api.example.com:8443/v1/orders", want: "api.example.com"},
		{name: "apex", raw: "https://example.com", want: "example.com"},
		{name: "invalid escape", raw: "https://example.com/%zz", want: ""},
		{name: "relative path", raw: "/v1/orders", want: ""},
		{name: "empty", raw: "", want: ""},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := HostOfURL(test.raw); got != test.want {
				t.Fatalf("HostOfURL(%q) = %q, want %q", test.raw, got, test.want)
			}
		})
	}
}

func TestHostsUnderZone(t *testing.T) {
	hosts := []string{
		"example.com", "api.example.com", "deep.api.example.com",
		"badexample.com", "example.com.evil",
	}
	got := HostsUnderZone("example.com", hosts)
	want := []string{"example.com", "api.example.com", "deep.api.example.com"}
	if !slices.Equal(got, want) {
		t.Fatalf("HostsUnderZone = %v, want %v", got, want)
	}
}

type probeLog struct {
	stage  string
	level  string
	host   string
	event  string
	detail string
}

type recordingProgress struct {
	logs []probeLog
}

func (p *recordingProgress) SetStage(context.Context, string, int, int) {}

func (p *recordingProgress) Logf(
	_ context.Context, stage, level, host, event, format string, args ...any,
) {
	p.logs = append(p.logs, probeLog{
		stage: stage, level: level, host: host, event: event,
		detail: fmt.Sprintf(format, args...),
	})
}

func openStageDB(t *testing.T) (*store.DB, int64, string) {
	t.Helper()
	dir := t.TempDir()
	st, err := store.New(dir)
	if err != nil {
		t.Fatal(err)
	}
	db, err := st.Open(t.Context(), "example.com")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	runID, err := db.StartRun(t.Context(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return db, runID, dir
}

func TestPrioritizedProbeHostsOrdersTaggedAndDropsDormant(t *testing.T) {
	db, runID, _ := openStageDB(t)
	hosts := []string{
		"zeta.example.com", "beta.example.com", "alpha.example.com",
		"gamma.example.com", "dead.example.com",
	}
	for _, host := range hosts {
		if err := db.UpsertSubdomain(t.Context(), host, []string{"test"}, time.Now(), runID); err != nil {
			t.Fatal(err)
		}
	}
	for _, tag := range []store.HostTagRow{
		{Hostname: "alpha.example.com", Tag: "graphql", Source: "test"},
		{Hostname: "beta.example.com", Tag: "api", Source: "test"},
		{Hostname: "gamma.example.com", Tag: "upload", Source: "test"},
	} {
		if err := db.UpsertHostTag(t.Context(), tag, runID); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.MarkSubdomainDormant(t.Context(), "dead.example.com"); err != nil {
		t.Fatal(err)
	}
	decisions := []gate.Decision{
		{Hostname: "zeta.example.com", Action: gate.ActionFull},
		{Hostname: "beta.example.com", Action: gate.ActionFull},
		{Hostname: "alpha.example.com", Action: gate.ActionFull},
		{Hostname: "alpha.example.com", Action: gate.ActionFull},
		{Hostname: "dead.example.com", Action: gate.ActionFull},
		{Hostname: "gamma.example.com", Action: gate.ActionFull},
		{Hostname: "record.example.com", Action: gate.ActionRecord},
		{Hostname: "excluded.example.com", Action: gate.ActionOutOfScope},
	}
	progress := &recordingProgress{}
	got, err := PrioritizedProbeHosts(
		t.Context(), db, decisions, progress, "enum", "example.com")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"alpha.example.com", "beta.example.com", "gamma.example.com", "zeta.example.com"}
	if !slices.Equal(got, want) {
		t.Fatalf("PrioritizedProbeHosts = %v, want %v", got, want)
	}
	if len(progress.logs) != 0 {
		t.Fatalf("unexpected logs: %+v", progress.logs)
	}
}

func TestPrioritizedProbeHostsWarnsAndKeepsAlphabeticalOrderOnTagReadFailure(t *testing.T) {
	db, runID, dir := openStageDB(t)
	for _, host := range []string{"zeta.example.com", "alpha.example.com", "beta.example.com", "dead.example.com"} {
		if err := db.UpsertSubdomain(t.Context(), host, []string{"test"}, time.Now(), runID); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.UpsertHostTag(t.Context(), store.HostTagRow{
		Hostname: "beta.example.com", Tag: "api", Source: "test",
	}, runID); err != nil {
		t.Fatal(err)
	}
	if err := db.MarkSubdomainDormant(t.Context(), "dead.example.com"); err != nil {
		t.Fatal(err)
	}
	dropHostTagsTable(t, dir)
	decisions := []gate.Decision{
		{Hostname: "zeta.example.com", Action: gate.ActionFull},
		{Hostname: "alpha.example.com", Action: gate.ActionFull},
		{Hostname: "beta.example.com", Action: gate.ActionFull},
		{Hostname: "dead.example.com", Action: gate.ActionFull},
	}
	progress := &recordingProgress{}
	got, err := PrioritizedProbeHosts(
		t.Context(), db, decisions, progress, "enum", "example.com")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"alpha.example.com", "beta.example.com", "zeta.example.com"}
	if !slices.Equal(got, want) {
		t.Fatalf("PrioritizedProbeHosts = %v, want %v", got, want)
	}
	if len(progress.logs) != 1 {
		t.Fatalf("logs = %+v, want one warn", progress.logs)
	}
	logged := progress.logs[0]
	if logged.stage != "enum" || logged.level != "warn" ||
		logged.event != "host tag read failed" ||
		!strings.Contains(logged.detail, "host priority disabled") {
		t.Fatalf("warn log = %+v", logged)
	}
}

func TestPrioritizedProbeHostsReturnsDormantReadError(t *testing.T) {
	db, _, _ := openStageDB(t)
	decisions := []gate.Decision{{Hostname: "alpha.example.com", Action: gate.ActionFull}}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	got, err := PrioritizedProbeHosts(
		t.Context(), db, decisions, &recordingProgress{}, "enum", "example.com")
	if err == nil {
		t.Fatal("expected dormant read error on closed database")
	}
	if got != nil {
		t.Fatalf("hosts = %v, want nil on error", got)
	}
}

// dropHostTagsTable faults the tag read while leaving the rest of the
// run database readable, pinning the warn-and-fallback branch.
func dropHostTagsTable(t *testing.T, dir string) {
	t.Helper()
	dbPath := filepath.Join(dir, "example.com", "target.db")
	raw, err := sql.Open("sqlite", "file:"+dbPath+"?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = raw.Close() }()
	if _, err := raw.Exec("DROP TABLE host_tags"); err != nil {
		t.Fatalf("dropping host_tags: %v", err)
	}
}
