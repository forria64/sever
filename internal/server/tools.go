// Package server wires the five MCP tools onto the official Go SDK
// over stdio: probe, list_targets, view_target, logs, clear_targets.
// The model's role: one call to start, sliced reads, judgment.
package server

import (
	"context"
	"fmt"
	"log/slog"
	"sort"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/forria/sever/internal/config"
	"github.com/forria/sever/internal/jobs"
	"github.com/forria/sever/internal/store"
)

// Preamble is the RECON TARGET ONLY scope note carried in every tool
// docstring: the server is for recon on declared bug bounty targets.
const Preamble = "RECON TARGET ONLY: run against hosts you are " +
	"authorized to test (declared bug bounty program scope)."

// Server owns the tool handlers.
type Server struct {
	Manager *jobs.Manager
	Store   *store.Store
	Config  *config.Config
	Logger  *slog.Logger
	Runner  jobs.Runner
}

// Register attaches the five tools to the MCP server.
func (s *Server) Register(mcpServer *mcp.Server) {
	mcp.AddTool(mcpServer, &mcp.Tool{
		Name: "probe",
		Description: Preamble + " Start a background recon run for one " +
			"target domain. Returns the run id immediately; results " +
			"accumulate in the target database. A duplicate call on an " +
			"active run returns the existing run id.",
	}, s.probe)

	mcp.AddTool(mcpServer, &mcp.Tool{
		Name: "list_targets",
		Description: Preamble + " List stored target databases with the " +
			"latest run's status (running with stage progress, " +
			"interrupted, completed) and freshness.",
	}, s.listTargets)

	mcp.AddTool(mcpServer, &mcp.Tool{
		Name: "view_target",
		Description: Preamble + " Read one target database. section picks " +
			"the slice (summary, subdomains, urls, dns, ips, pages, " +
			"docs, bundles, endpoints, secrets, maps, routes, deps, " +
			"forms, fields, versions, pulse, takeover, ports, mail, " +
			"mail_records, cves); query filters, limit caps the rows.",
	}, s.viewTarget)

	mcp.AddTool(mcpServer, &mcp.Tool{
		Name: "logs",
		Description: Preamble + " Read run log events for one target: " +
			"filter by run, stage, level; tail caps the newest events " +
			"returned (default 50).",
	}, s.logs)

	mcp.AddTool(mcpServer, &mcp.Tool{
		Name: "clear_targets",
		Description: Preamble + " Delete one target database (or all with " +
			"confirm=true). An active run is cancelled first, then the " +
			"file is deleted. confirm=true is required.",
	}, s.clearTargets)

	mcpServer.AddResource(&mcp.Resource{
		URI:  docResourceURI,
		Name: "sever usage",
		Description: Preamble + " The server's usage doctrine: the five " +
			"tools, the six pipeline stages, the gate classes, the " +
			"view_target sections, and the destructive-action discipline.",
		MIMEType: "text/markdown",
	}, s.readDoc)
}

// probeInput is the probe tool's argument type.
type probeInput struct {
	Domain string `json:"domain" jsonschema:"the target domain"`
}

// probeOutput reports the accepted run.
type probeOutput struct {
	Domain string `json:"domain"`
	RunID  int64  `json:"run_id"`
	Status string `json:"status"`
}

func (s *Server) probe(
	ctx context.Context, _ *mcp.CallToolRequest, input probeInput,
) (*mcp.CallToolResult, probeOutput, error) {
	domain, runID, err := s.Manager.Spawn(ctx, s.Runner, input.Domain)
	if err != nil {
		return nil, probeOutput{}, err
	}
	return nil, probeOutput{
		Domain: string(domain),
		RunID:  runID,
		Status: "started",
	}, nil
}

// listTargetsInput takes no arguments.
type listTargetsInput struct{}

// targetStatus is one row of list_targets output.
type targetStatus struct {
	Domain     string `json:"domain"`
	RunID      int64  `json:"run_id"`
	State      string `json:"state"`
	Stage      string `json:"stage"`
	HostsDone  int    `json:"hosts_done"`
	HostsTotal int    `json:"hosts_total"`
	URLsDone   int    `json:"urls_done"`
	URLsTotal  int    `json:"urls_total"`
	PagesDone  int    `json:"pages_done"`
	PagesTotal int    `json:"pages_total"`
	StartedAt  string `json:"started_at"`
}

func (s *Server) listTargets(
	_ context.Context, _ *mcp.CallToolRequest, _ listTargetsInput,
) (*mcp.CallToolResult, []targetStatus, error) {
	domains, err := s.Store.List()
	if err != nil {
		return nil, nil, err
	}
	sort.Strings(domains)
	out := make([]targetStatus, 0, len(domains))
	for _, domain := range domains {
		status, err := s.Manager.StatusOf(jobs.Domain(domain))
		if err != nil {
			continue
		}
		out = append(out, targetStatus{
			Domain:     status.Domain,
			RunID:      status.RunID,
			State:      status.State,
			Stage:      status.Stage,
			HostsDone:  status.HostsDone,
			HostsTotal: status.HostsTotal,
			URLsDone:   status.URLsDone,
			URLsTotal:  status.URLsTotal,
			PagesDone:  status.PagesDone,
			PagesTotal: status.PagesTotal,
			StartedAt:  status.StartedAt,
		})
	}
	return nil, out, nil
}

// viewTargetInput picks the section slice.
type viewTargetInput struct {
	Domain string `json:"domain" jsonschema:"the target domain"`
	// Section values: summary, subdomains, urls, dns, ips, pages,
	// docs, bundles, endpoints, secrets, maps, routes, deps, forms,
	// fields, versions, pulse, takeover, ports, mail, mail_records,
	// cves.
	Section string `json:"section" jsonschema:"section slice to read"`
	Query   string `json:"query" jsonschema:"optional substring filter"`
	Limit   int    `json:"limit" jsonschema:"row cap, defaults to fetch.default_view_limit"`
}

func (s *Server) viewTarget(
	ctx context.Context, _ *mcp.CallToolRequest, input viewTargetInput,
) (*mcp.CallToolResult, map[string]any, error) {
	domain, err := jobs.NormalizeDomain(input.Domain)
	if err != nil {
		return nil, nil, err
	}
	db, err := s.Store.Open(ctx, string(domain))
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = db.Close() }()

	limit := input.Limit
	if limit <= 0 {
		limit = s.Config.Fetch.DefaultViewLimit
	}
	if limit > s.Config.Storage.MaxSectionRecords {
		limit = s.Config.Storage.MaxSectionRecords
	}
	switch input.Section {
	case "", "summary":
		return nil, renderSummary(ctx, db, string(domain)), nil
	case "subdomains":
		rows, err := db.ListSubdomains(ctx, input.Query, limit)
		return rowsOf(rows, err)
	case "urls":
		rows, err := db.ListURLs(ctx, limit)
		return rowsOf(rows, err)
	case "dns":
		rows, err := db.ListDNS(ctx, input.Query, limit)
		return rowsOf(rows, err)
	case "ips":
		rows, err := db.ListIPRecords(ctx, input.Query, limit)
		return rowsOf(rows, err)
	case "pages":
		rows, err := db.ListPages(ctx, input.Query, limit)
		return rowsOf(rows, err)
	case "docs":
		rows, err := db.ListDocs(ctx, input.Query, limit)
		return rowsOf(rows, err)
	case "bundles":
		rows, err := db.ListBundles(ctx, input.Query, limit)
		return rowsOf(rows, err)
	case "endpoints":
		rows, err := db.ListEndpoints(ctx, input.Query, limit)
		return rowsOf(rows, err)
	case "secrets":
		rows, err := db.ListSecrets(ctx, limit)
		return rowsOf(rows, err)
	case "maps":
		rows, err := db.ListSourceMaps(ctx, limit)
		return rowsOf(rows, err)
	case "routes":
		rows, err := db.ListRoutes(ctx, limit)
		return rowsOf(rows, err)
	case "deps":
		rows, err := db.ListBundleDeps(ctx, limit)
		return rowsOf(rows, err)
	case "forms":
		rows, err := db.ListForms(ctx, input.Query, limit)
		return rowsOf(rows, err)
	case "fields":
		rows, err := db.ListCustomFields(ctx, limit)
		return rowsOf(rows, err)
	case "versions":
		rows, err := db.ListTechVersions(ctx, input.Query, limit)
		return rowsOf(rows, err)
	case "pulse":
		rows, err := db.ListPulseResults(ctx, input.Query, limit)
		return rowsOf(rows, err)
	case "takeover":
		rows, err := db.ListTakeover(ctx, limit)
		return rowsOf(rows, err)
	case "ports":
		rows, err := db.ListPorts(ctx, input.Query, limit)
		return rowsOf(rows, err)
	case "mail":
		rows, err := db.ListMailFindings(ctx, limit)
		return rowsOf(rows, err)
	case "mail_records":
		rows, err := db.ListMailRecords(ctx, input.Query, limit)
		return rowsOf(rows, err)
	case "cves":
		rows, err := db.ListCVEs(ctx, limit)
		return rowsOf(rows, err)
	default:
		return nil, nil, fmt.Errorf("unknown section %q", input.Section)
	}
}

// logsInput filters run events.
type logsInput struct {
	Domain string `json:"domain" jsonschema:"the target domain"`
	Run    int64  `json:"run" jsonschema:"run id, default latest"`
	Stage  string `json:"stage" jsonschema:"optional stage filter"`
	Level  string `json:"level" jsonschema:"optional level filter"`
	Tail   int    `json:"tail" jsonschema:"newest events to return, defaults to fetch.default_log_tail"`
}

func (s *Server) logs(
	ctx context.Context, _ *mcp.CallToolRequest, input logsInput,
) (*mcp.CallToolResult, map[string]any, error) {
	domain, err := jobs.NormalizeDomain(input.Domain)
	if err != nil {
		return nil, nil, err
	}
	db, err := s.Store.Open(ctx, string(domain))
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = db.Close() }()

	runID := input.Run
	if runID == 0 {
		latest, err := db.LatestRun(ctx)
		if err != nil {
			return nil, nil, fmt.Errorf("no runs for %s", domain)
		}
		runID = latest.ID
	}
	tail := input.Tail
	if tail <= 0 {
		tail = s.Config.Fetch.DefaultLogTail
	}
	if tail > s.Config.Storage.MaxSectionRecords {
		tail = s.Config.Storage.MaxSectionRecords
	}
	events, err := db.ListLogEvents(ctx, store.LogFilter{
		RunID: runID, Stage: input.Stage, Level: strings.ToLower(input.Level), Tail: tail,
	})
	if err != nil {
		return nil, nil, err
	}
	return nil, map[string]any{"events": events}, nil
}

// clearTargetsInput deletes one or all targets.
type clearTargetsInput struct {
	Domain  string `json:"domain" jsonschema:"target domain, or 'all'"`
	Confirm bool   `json:"confirm" jsonschema:"must be true to delete"`
}

func (s *Server) clearTargets(
	_ context.Context, _ *mcp.CallToolRequest, input clearTargetsInput,
) (*mcp.CallToolResult, map[string]any, error) {
	if !input.Confirm {
		return nil, nil, fmt.Errorf("confirm=true is required to delete")
	}
	if strings.EqualFold(input.Domain, "all") {
		domains, err := s.Store.List()
		if err != nil {
			return nil, nil, err
		}
		s.Manager.CancelAll()
		for _, domain := range domains {
			if err := s.Store.Delete(domain); err != nil {
				return nil, nil, err
			}
		}
		return nil, map[string]any{"deleted": domains}, nil
	}
	if err := s.Manager.DeleteTarget(input.Domain); err != nil {
		return nil, nil, err
	}
	return nil, map[string]any{"deleted": input.Domain}, nil
}
