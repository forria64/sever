package jobs

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/forria/sever/internal/config"
	"github.com/forria/sever/internal/store"
	"github.com/forria/sever/internal/surface"
)

// TestFirstIPRejectsNonAddresses pins the crawl-health contract: the
// IPs column can carry a CNAME chain hostname, and such an entry never
// qualifies as an IP key.
func TestFirstIPRejectsNonAddresses(t *testing.T) {
	tests := []struct {
		name string
		ips  []string
		want string
		ok   bool
	}{
		{"resolved address", []string{"192.0.2.10"}, "192.0.2.10", true},
		{"empty entries skipped", []string{"", "192.0.2.11"}, "192.0.2.11", true},
		{"hostname entry never qualifies", []string{"cdn.example.com"}, "", false},
		{"hostname before address", []string{"cdn.example.com", "192.0.2.12"}, "192.0.2.12", true},
		{"no entries", nil, "", false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, ok := firstIP(test.ips)
			if ok != test.ok || got != test.want {
				t.Fatalf("firstIP(%v) = %q, %v; want %q, %v", test.ips, got, ok, test.want, test.ok)
			}
		})
	}
}

// TestGroupHostsByIPKeyShapes pins the group key shapes: resolved
// hosts group under their IP, hosts without a usable address key by
// hostname as singleton pacing groups.
func TestGroupHostsByIPKeyShapes(t *testing.T) {
	hosts := []string{"a.example.com", "b.example.com", "dead.example.com"}
	ipsByHost := map[string][]string{
		"a.example.com":    {"192.0.2.10"},
		"b.example.com":    {"192.0.2.10"},
		"dead.example.com": {"cname.example.net"},
	}
	groups := groupHostsByIP(hosts, ipsByHost)
	if got := groups["192.0.2.10"]; len(got) != 2 {
		t.Fatalf("shared-IP group wrong: %v", groups["192.0.2.10"])
	}
	if got := groups["dead.example.com"]; len(got) != 1 || got[0] != "dead.example.com" {
		t.Fatalf("unresolved host must key by its own hostname: %v", groups["dead.example.com"])
	}
	if _, exists := groups["cname.example.net"]; exists {
		t.Fatalf("hostname entry leaked as a group key: %v", groups)
	}
}

// TestMergeCrawlStatsRecovered pins the second-pass evidence math:
// hosts recovered are the retry hosts the settled failure set no
// longer lists, attributed to their retry group.
func TestMergeCrawlStatsRecovered(t *testing.T) {
	first := surface.DispatchResult{GroupStats: map[string]*surface.GroupStat{
		"192.0.2.10": {HostsTotal: 3, HostsFailed: 2, FetchTimeouts: 4},
	}}
	retry := surface.DispatchResult{GroupStats: map[string]*surface.GroupStat{
		"192.0.2.10": {HostsTotal: 2, FetchTimeouts: 1, ParkEvents: 1},
	}}
	retryGroups := map[string][]string{"192.0.2.10": {"a.example.com", "b.example.com"}}
	groups := map[string][]string{
		"192.0.2.10": {"a.example.com", "b.example.com", "c.example.com"},
	}
	finalFailed := map[string]bool{"b.example.com": true}

	merged := mergeCrawlStats(first, retry, true, retryGroups, groups, finalFailed)
	stat := merged.GroupStats["192.0.2.10"]
	if stat == nil {
		t.Fatal("merged stat missing")
	}
	if stat.HostsRecovered != 1 {
		t.Fatalf("hosts recovered = %d, want 1", stat.HostsRecovered)
	}
	if stat.HostsFailed != 1 {
		t.Fatalf("hosts failed = %d, want 1", stat.HostsFailed)
	}
	if stat.HostsTotal != 3 {
		t.Fatalf("hosts total = %d, want first pass's 3", stat.HostsTotal)
	}
	if stat.FetchTimeouts != 5 || stat.ParkEvents != 1 {
		t.Fatalf("ledger evidence fold wrong: %+v", stat)
	}
}

// TestMergeCrawlStatsNoRetry keeps the first pass unchanged when the
// retry pass never ran.
func TestMergeCrawlStatsNoRetry(t *testing.T) {
	first := surface.DispatchResult{GroupStats: map[string]*surface.GroupStat{
		"192.0.2.10": {HostsTotal: 2, HostsFailed: 2, FetchTimeouts: 2},
	}}
	merged := mergeCrawlStats(first, surface.DispatchResult{}, false, nil,
		map[string][]string{"192.0.2.10": {"a.example.com", "b.example.com"}},
		map[string]bool{"a.example.com": true, "b.example.com": true})
	stat := merged.GroupStats["192.0.2.10"]
	if stat.HostsRecovered != 0 {
		t.Fatalf("hosts recovered = %d, want 0", stat.HostsRecovered)
	}
	if stat.HostsFailed != 2 {
		t.Fatalf("hosts failed = %d, want 2", stat.HostsFailed)
	}
}

// TestWriteCrawlHealthSkipsHostnameKeys pins the table's IP-keyed
// contract: a hostname-keyed singleton group (host with no resolved
// address) persists no row, because the table has no IP to attribute
// it to.
func TestWriteCrawlHealthSkipsHostnameKeys(t *testing.T) {
	db, runID := openHealthStore(t)
	result := surface.DispatchResult{GroupStats: map[string]*surface.GroupStat{
		"192.0.2.10":        {HostsTotal: 2, HostsFailed: 0},
		"cname.example.net": {HostsTotal: 1, HostsFailed: 1},
	}}
	writeCrawlHealth(context.Background(), db, runID, Progress{}, "example.com", result)
	rows, err := db.ListCrawlHealth(context.Background(), runID, "", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 {
		t.Fatalf("crawl health rows = %d, want only the IP-keyed row: %+v", len(rows), rows)
	}
	if rows[0].IP != "192.0.2.10" {
		t.Fatalf("row IP = %q, want 192.0.2.10", rows[0].IP)
	}
}

// TestWriteCrawlHealthSkipsOnCancel pins the cancel rule: a cancelled
// crawl's partial aggregates never persist as outcome ok rows.
func TestWriteCrawlHealthSkipsOnCancel(t *testing.T) {
	db, runID := openHealthStore(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	result := surface.DispatchResult{GroupStats: map[string]*surface.GroupStat{
		"192.0.2.10": {HostsTotal: 2, HostsFailed: 0},
	}}
	writeCrawlHealth(ctx, db, runID, Progress{}, "example.com", result)
	rows, err := db.ListCrawlHealth(context.Background(), runID, "", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 0 {
		t.Fatalf("cancelled crawl persisted health rows: %+v", rows)
	}
}

func openHealthStore(t *testing.T) (*store.DB, int64) {
	t.Helper()
	cfg, err := config.LoadDefault()
	if err != nil {
		t.Fatal(err)
	}
	_ = cfg
	st, err := store.New(filepath.Join(t.TempDir(), "targets"))
	if err != nil {
		t.Fatal(err)
	}
	db, err := st.Open(context.Background(), "example.com")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	runID, err := db.StartRun(context.Background(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return db, runID
}
