package query

import (
	"context"
	"testing"
	"time"

	"github.com/forria64/sever/internal/store"
)

func TestHostsAndIPsInventoriesExcludeOutOfScopeRows(t *testing.T) {
	target, db := testTarget(t)
	ctx := context.Background()
	runID, err := db.StartRun(ctx, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	for _, host := range []string{"app.example.com", "excluded.example.com"} {
		if err := db.UpsertSubdomain(ctx, host, []string{"test"}, now, runID); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.SetSubdomainIPs(ctx, "app.example.com", []string{"192.0.2.1"}, runID); err != nil {
		t.Fatal(err)
	}
	if err := db.SetSubdomainIPs(ctx, "excluded.example.com", []string{"192.0.2.2"}, runID); err != nil {
		t.Fatal(err)
	}
	if err := db.UpsertDNS(ctx, "alt.other.org", "A", "192.0.2.3", 0, runID); err != nil {
		t.Fatal(err)
	}
	if err := db.SetScope(ctx, []store.ScopeEntry{
		{Entry: "app.example.com", Kind: "exact", Mode: "include"},
		{Entry: "excluded.example.com", Kind: "exact", Mode: "exclude"},
	}, runID); err != nil {
		t.Fatal(err)
	}
	hosts, err := target.Hosts(ctx, "", 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(hosts.Rows) != 1 || hosts.Rows[0].Domain != "app.example.com" || hosts.Rows[0].Scope != ScopeInScope {
		t.Fatalf("host inventory = %+v, want only the in-scope host", hosts.Rows)
	}
	if hosts.Total != 1 || hosts.Truncated {
		t.Fatalf("host totals = %+v", hosts)
	}
	ips, err := target.IPs(ctx, "", 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(ips.Rows) != 1 || ips.Rows[0].IP != "192.0.2.1" || ips.Rows[0].Scope != ScopeInScope {
		t.Fatalf("ip inventory = %+v, want only the in-scope IP", ips.Rows)
	}
	if ips.Total != 1 || ips.Truncated {
		t.Fatalf("ip totals = %+v", ips)
	}
	detail, err := target.HostDetail(ctx, "excluded.example.com", DetailOptions{Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	if detail.Host.Scope != ScopeOutOfScope {
		t.Fatalf("recorded out-of-scope host detail scope = %q", detail.Host.Scope)
	}
}
