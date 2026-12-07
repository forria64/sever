package server

import (
	"context"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/forria/sever/internal/store"
)

// rowsOf wraps a row list or error into the tool's three-value return.
func rowsOf(rows any, err error, domain string) (*mcp.CallToolResult, map[string]any, error) {
	if err != nil {
		return failedResult(err, domain), nil, nil
	}
	return nil, map[string]any{"rows": rows}, nil
}

// summary is the compact default view: counts per section plus the run
// state. This is what view_target returns with no section.
func renderSummary(ctx context.Context, db *store.DB, domain string) map[string]any {
	out := map[string]any{"domain": domain}

	counts := map[string]func(context.Context) (int, error){
		"subdomains": func(ctx context.Context) (int, error) {
			return db.CountSubdomains(ctx, "")
		},
		"urls":  func(ctx context.Context) (int, error) { return db.CountURLs(ctx) },
		"pages": func(ctx context.Context) (int, error) { return db.CountPages(ctx) },
		"ips":   func(ctx context.Context) (int, error) { return db.CountIPRecords(ctx) },
	}
	for name, counter := range counts {
		if count, err := counter(ctx); err == nil {
			out[name] = count
		} else {
			out[name] = -1
		}
	}

	if run, err := db.LatestRun(ctx); err == nil {
		out["run_id"] = run.ID
		out["state"] = run.State
		out["stage"] = run.Stage
		out["hosts_done"] = run.HostsDone
		out["hosts_total"] = run.HostsTotal
	} else {
		out["run_id"] = nil
	}
	return out
}
