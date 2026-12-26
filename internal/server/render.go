package server

import (
	"context"
	"fmt"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/forria64/sever/internal/store"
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
	var failures []string
	for name, counter := range counts {
		count, err := counter(ctx)
		if err == nil {
			out[name] = count
			continue
		}
		// A failed count is surfaced, not swallowed into an in-band
		// sentinel: the summary contract never promised a -1 shape.
		failures = append(failures, fmt.Sprintf("%s: %v", name, err))
	}
	if len(failures) > 0 {
		out["errors"] = failures
	}

	if run, err := db.LatestRun(ctx); err == nil {
		out["run_id"] = run.ID
		out["state"] = run.State
		out["stage"] = run.Stage
		out["done"] = run.Done
		out["total"] = run.Total
	} else {
		out["run_id"] = nil
	}
	return out
}
