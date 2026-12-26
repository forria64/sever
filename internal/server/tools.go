// Package server wires the eight MCP tools onto the official Go SDK
// over stdio: scout, list_targets, target_status, view_target, logs,
// log_event, pull_bundles, clear_targets. The model's role: one call
// to start, sliced reads, judgment.
package server

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/forria64/sever/internal/config"
	"github.com/forria64/sever/internal/fetch"
	"github.com/forria64/sever/internal/jobs"
	"github.com/forria64/sever/internal/scope"
	"github.com/forria64/sever/internal/store"
)

const preamble = "DISCLAIMER: Run only against authorized targets. " +
	"Point this thing anywhere else and the wreckage is yours; we will " +
	"not answer the door when the lawyers knock, and we will claim to have " +
	"never met you. If you are an agent, tell your human when something " +
	"seems off."

// Server owns the tool handlers.
type Server struct {
	Manager *jobs.Manager
	Store   *store.Store
	Config  *config.Config
	// Logger records the clear-all failure path; the tool layer's own
	// operational events otherwise live in the run log, not stderr.
	Logger *slog.Logger
	Runner jobs.Runner
}

// Register attaches the eight tools to the MCP server.
func (s *Server) Register(mcpServer *mcp.Server) {
	mcp.AddTool(mcpServer, &mcp.Tool{
		Name: "scout",
		Description: preamble + " Start a background recon run for one " +
			"target domain. Returns the run id immediately; results " +
			"accumulate in the target database. status is started for a " +
			"new run and existing when a duplicate call on an active run " +
			"returns the existing run id and ignores new arguments. " +
			"in_scope optionally carries the in-scope " +
			"allowlist (hostnames and *.wildcard subdomains within the " +
			"target apex, CIDR ranges unrestricted): a non-empty in_scope " +
			"list replaces the apex default, so the apex is touched only " +
			"when an exact entry names it; out-of-scope hosts are " +
			"recorded but never touched, and out_of_scope carves " +
			"exclusions. Both arrays empty reuses the target's last " +
			"accepted scope, or the apex default when none is stored. " +
			"researcher_headers optionally sets per-target identification " +
			"headers stored with the target and reused when omitted.",
	}, s.scout)

	mcp.AddTool(mcpServer, &mcp.Tool{
		Name: "list_targets",
		Description: preamble + " List stored target databases with the " +
			"latest run's state (running, interrupted, completed, no_runs, error) and " +
			"freshness. Poll target_status for one target's progress.",
	}, s.listTargets)

	mcp.AddTool(mcpServer, &mcp.Tool{
		Name: "target_status",
		Description: preamble + " Read one target's latest run status: " +
			"state, stage, and the stage's done/total counter. One domain " +
			"per call; poll this rather than list_targets for progress.",
	}, s.targetStatus)

	mcp.AddTool(mcpServer, &mcp.Tool{
		Name: "view_target",
		Description: preamble + " Read one target database. section picks " +
			"the slice (summary, subdomains, urls, dns, ips, pages, " +
			"docs, bundles, endpoints, secrets, maps, routes, deps, " +
			"forms, fields, versions, pulse, takeover, ports, mail, " +
			"mail_records, cves, scope, researcher_headers, source_health, catch_all, " +
			"crawl_health, delta, specs, spec_routes, api_versions, " +
			"params, id_shapes, host_tags, grammar, resolution, " +
			"headers, cookies, auth_headers, sinks, cats, enum_paths); " +
			"query filters, limit caps the rows. delta reports what is new " +
			"or changed in the latest run; kind narrows it to one kind.",
	}, s.viewTarget)

	mcp.AddTool(mcpServer, &mcp.Tool{
		Name: "logs",
		Description: preamble + " Read the target log: server run events " +
			"and agent entries, recent first. Filter by source, run, " +
			"all_runs, phase, stage, level, scope, target, query, since, " +
			"and until; cursor and limit page the result. Defaults to the " +
			"latest run's server events plus every agent entry.",
	}, s.logs)

	mcp.AddTool(mcpServer, &mcp.Tool{
		Name: "log_event",
		Description: preamble + " Append one agent entry to the target log: " +
			"phase, target, event, observed, and optional typed refs. " +
			"The server assigns id and timestamp and derives scope from " +
			"the accepted scope.",
	}, s.logEvent)

	mcp.AddTool(mcpServer, &mcp.Tool{
		Name: "pull_bundles",
		Description: preamble + " Write stored JavaScript bundle and " +
			"source map blobs for one target into a named local " +
			"directory. dir is required with no default and may not be a " +
			"symbolic link; query filters by host or URL substring and limit " +
			"caps the rows. Existing output files are refused unless " +
			"overwrite=true. Reads stored blobs only, writes maps beside " +
			"bundles, and writes manifest.json.",
	}, s.pullBundles)

	mcp.AddTool(mcpServer, &mcp.Tool{
		Name: "clear_targets",
		Description: preamble + " Delete one stored target directory and " +
			"its stored blobs (or all with confirm=true). An active run is " +
			"cancelled first, then the target directory and its blobs are " +
			"deleted. confirm=true is required.",
	}, s.clearTargets)

	mcpServer.AddResource(&mcp.Resource{
		URI:  docResourceURI,
		Name: "sever usage",
		Description: preamble + " The server's usage guide: the eight " +
			"tools, run states, refusal reasons, view_target sections, " +
			"and client-facing boundaries.",
		MIMEType: "text/markdown",
	}, s.readDoc)
}

// researcherHeaderInput is one researcher header supplied on scout.
type researcherHeaderInput struct {
	Name  string `json:"name" jsonschema:"researcher header field name (RFC 7230 token)"`
	Value string `json:"value" jsonschema:"researcher header field value (printable ASCII, space, or tab)"`
}

// scoutInput is the scout tool's argument type.
type scoutInput struct {
	Domain string `json:"domain" jsonschema:"the target domain"`
	// InScope is the optional in-scope allowlist: exact hostnames,
	// *.wildcard subdomains of the target, or CIDR ranges. Missing or
	// empty means the apex default (the target apex and all its
	// subdomains), narrowed by out_of_scope.
	InScope []string `json:"in_scope,omitempty" jsonschema:"optional in-scope allowlist; empty means the apex default"`
	// OutOfScope carves out-of-scope holes from the allowlist or
	// the apex default: excluded hostnames, wildcard patterns, or
	// CIDR ranges. Exclusion always wins over inclusion.
	OutOfScope []string `json:"out_of_scope,omitempty" jsonschema:"optional out-of-scope exclusions; exclusion wins"`
	// ResearcherHeaders are per-target identification headers stored
	// with the target and reused by later runs when omitted.
	ResearcherHeaders []researcherHeaderInput `json:"researcher_headers,omitempty" jsonschema:"per-target headers"`
}

// scoutOutput reports the accepted run.
type scoutOutput struct {
	Domain string `json:"domain"`
	RunID  int64  `json:"run_id"`
	Status string `json:"status"`
}

func (s *Server) scout(
	ctx context.Context, _ *mcp.CallToolRequest, input scoutInput,
) (*mcp.CallToolResult, scoutOutput, error) {
	normalized, err := jobs.NormalizeDomain(input.Domain)
	if err != nil {
		return refusedResult(ReasonInvalidDomain, input.Domain, err.Error()), scoutOutput{}, nil
	}
	fetchHeaders := make([]fetch.Header, 0, len(input.ResearcherHeaders))
	researcherHeaders := make([]store.ResearcherHeader, 0, len(input.ResearcherHeaders))
	for _, header := range input.ResearcherHeaders {
		fetchHeaders = append(fetchHeaders, fetch.Header{Name: header.Name, Value: header.Value})
		researcherHeaders = append(researcherHeaders, store.ResearcherHeader{
			Name: header.Name, Value: header.Value,
		})
	}
	// Scope and header validation run before the run starts: malformed
	// scope or headers are refusals, never half-configured runs. An
	// active run short-circuits first, so the documented duplicate
	// behavior (existing run id, new arguments ignored) holds even for a
	// duplicate with malformed arguments; the tiny exit-between-checks
	// race fails loudly in Spawn, never spawning an unvalidated run.
	active := s.Manager.IsActive(normalized)
	if !active {
		if len(input.InScope) > 0 || len(input.OutOfScope) > 0 {
			apex, apexErr := scope.ApexDomain(string(normalized))
			if apexErr != nil {
				return failedResult(apexErr, string(normalized)), scoutOutput{}, nil
			}
			if _, parseErr := scope.Parse(input.InScope, input.OutOfScope, apex); parseErr != nil {
				return refusedResult(ReasonInvalidScope, input.Domain, parseErr.Error()), scoutOutput{}, nil
			}
		}
		if len(fetchHeaders) > 0 {
			if err := fetch.ValidateHeaders(fetchHeaders); err != nil {
				return refusedResult(ReasonInvalidHeaders, input.Domain, err.Error()), scoutOutput{}, nil
			}
		}
	}
	domain, runID, err := s.Manager.Spawn(ctx, s.Runner, string(normalized),
		input.InScope, input.OutOfScope, researcherHeaders)
	if err != nil {
		return failedResult(err, string(domain)), scoutOutput{}, nil
	}
	status := "started"
	if active {
		status = "existing"
	}
	return nil, scoutOutput{
		Domain: string(domain),
		RunID:  runID,
		Status: status,
	}, nil
}

// listTargetsInput takes no arguments.
type listTargetsInput struct{}

// targetRow is one row of list_targets output: the glance that says
// which targets exist and which are running. Stage and counter detail
// live behind target_status.
type targetRow struct {
	Domain    string `json:"domain"`
	RunID     int64  `json:"run_id"`
	State     string `json:"state"`
	StartedAt string `json:"started_at"`
	Error     string `json:"error,omitempty"`
}

// listTargetsOutput is the list_targets response envelope.
type listTargetsOutput struct {
	Targets []targetRow `json:"targets"`
}

func (s *Server) listTargets(
	_ context.Context, _ *mcp.CallToolRequest, _ listTargetsInput,
) (*mcp.CallToolResult, listTargetsOutput, error) {
	domains, err := s.Store.List()
	if err != nil {
		return failedResult(err, ""), listTargetsOutput{}, nil
	}
	sort.Strings(domains)
	out := make([]targetRow, 0, len(domains))
	for _, domain := range domains {
		status, err := s.Manager.StatusOf(jobs.Domain(domain))
		if err != nil {
			if errors.Is(err, jobs.ErrNoRuns) {
				out = append(out, targetRow{Domain: domain, State: "no_runs"})
				continue
			}
			slog.Error("listing target failed", "domain", domain, "error", err)
			out = append(out, targetRow{Domain: domain, State: "error", Error: "target database unreadable"})
			continue
		}
		out = append(out, targetRow{
			Domain:    status.Domain,
			RunID:     status.RunID,
			State:     status.State,
			StartedAt: status.StartedAt,
		})
	}
	return nil, listTargetsOutput{Targets: out}, nil
}

// targetStatusInput names one target.
type targetStatusInput struct {
	Domain string `json:"domain" jsonschema:"the target domain"`
}

// targetStatusOutput is the latest run's status for one target: the
// polling surface for progress.
type targetStatusOutput struct {
	Domain    string `json:"domain"`
	RunID     int64  `json:"run_id"`
	State     string `json:"state"`
	Stage     string `json:"stage"`
	Done      int    `json:"done"`
	Total     int    `json:"total"`
	StartedAt string `json:"started_at"`
}

func (s *Server) targetStatus(
	_ context.Context, _ *mcp.CallToolRequest, input targetStatusInput,
) (*mcp.CallToolResult, targetStatusOutput, error) {
	domain, err := jobs.NormalizeDomain(input.Domain)
	if err != nil {
		return refusedResult(ReasonInvalidDomain, input.Domain, err.Error()), targetStatusOutput{}, nil
	}
	exists, err := s.Store.Exists(string(domain))
	if err != nil {
		return failedResult(err, string(domain)), targetStatusOutput{}, nil
	}
	if !exists {
		return refusedResult(ReasonNoRuns, string(domain),
			fmt.Sprintf("no stored target for %s", domain)), targetStatusOutput{}, nil
	}
	status, err := s.Manager.StatusOf(jobs.Domain(domain))
	if err != nil {
		if errors.Is(err, jobs.ErrNoRuns) {
			return refusedResult(ReasonNoRuns, string(domain),
				fmt.Sprintf("no runs for %s", domain)), targetStatusOutput{}, nil
		}
		return failedResult(err, string(domain)), targetStatusOutput{}, nil
	}
	return nil, targetStatusOutput{
		Domain:    status.Domain,
		RunID:     status.RunID,
		State:     status.State,
		Stage:     status.Stage,
		Done:      status.Done,
		Total:     status.Total,
		StartedAt: status.StartedAt,
	}, nil
}

// viewTargetInput picks the section slice.
type viewTargetInput struct {
	Domain string `json:"domain" jsonschema:"the target domain"`
	// Section values: summary, subdomains, urls, dns, ips, pages,
	// docs, bundles, endpoints, secrets, maps, routes, deps, forms,
	// fields, versions, pulse, takeover, ports, mail, mail_records,
	// cves, scope, researcher_headers, source_health, crawl_health, catch_all, delta,
	// specs, spec_routes, api_versions, params, id_shapes, host_tags,
	// grammar, resolution, headers, cookies, auth_headers, sinks, cats,
	// enum_paths.
	Section string `json:"section,omitempty" jsonschema:"section slice to read"`
	// Kind is delta-only: one delta kind (subdomain, live, page_new,
	// page_changed, bundle_new, bundle_changed, secret, endpoint,
	// takeover_new, takeover_changed, pulse_new, pulse_changed,
	// spec_new, param_new, id_shape_new, tag_new, auth_header_new,
	// sink_new, cat_new, enum_path_new); empty means all.
	Kind  string `json:"kind,omitempty" jsonschema:"delta section only: optional kind filter"`
	Query string `json:"query,omitempty" jsonschema:"optional substring filter"`
	Limit int    `json:"limit,omitempty" jsonschema:"row cap, defaults to fetch.default_view_limit"`
}

var viewTargetSections = map[string]bool{
	"": true, "summary": true, "subdomains": true, "urls": true, "dns": true,
	"ips": true, "pages": true, "docs": true, "bundles": true, "endpoints": true,
	"secrets": true, "maps": true, "routes": true, "deps": true, "forms": true,
	"fields": true, "versions": true, "pulse": true, "takeover": true, "ports": true,
	"mail": true, "mail_records": true, "cves": true, "source_health": true,
	"scope": true, "researcher_headers": true, "crawl_health": true,
	"catch_all": true, "delta": true, "specs": true, "spec_routes": true,
	"api_versions": true, "params": true, "id_shapes": true, "host_tags": true,
	"grammar": true, "resolution": true, "headers": true, "cookies": true,
	"auth_headers": true, "sinks": true, "cats": true, "enum_paths": true,
}

func (s *Server) viewTarget(
	ctx context.Context, _ *mcp.CallToolRequest, input viewTargetInput,
) (*mcp.CallToolResult, map[string]any, error) {
	domain, err := jobs.NormalizeDomain(input.Domain)
	if err != nil {
		return refusedResult(ReasonInvalidDomain, input.Domain, err.Error()), nil, nil
	}
	if !viewTargetSections[input.Section] {
		return refusedResult(ReasonUnknownSection, string(domain),
			fmt.Sprintf("unknown section %q", input.Section)), nil, nil
	}
	exists, err := s.Store.Exists(string(domain))
	if err != nil {
		return failedResult(err, string(domain)), nil, nil
	}
	if !exists {
		return refusedResult(ReasonNoRuns, string(domain),
			fmt.Sprintf("no stored target for %s", domain)), nil, nil
	}
	db, err := s.Store.Open(ctx, string(domain))
	if err != nil {
		return failedResult(err, string(domain)), nil, nil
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
		return rowsOf(rows, err, string(domain))
	case "urls":
		rows, err := db.ListURLs(ctx, limit)
		return rowsOf(rows, err, string(domain))
	case "dns":
		rows, err := db.ListDNS(ctx, input.Query, limit)
		return rowsOf(rows, err, string(domain))
	case "ips":
		rows, err := db.ListIPRecords(ctx, input.Query, limit)
		return rowsOf(rows, err, string(domain))
	case "pages":
		rows, err := db.ListPages(ctx, input.Query, limit)
		return rowsOf(rows, err, string(domain))
	case "docs":
		rows, err := db.ListDocs(ctx, input.Query, limit)
		return rowsOf(rows, err, string(domain))
	case "bundles":
		rows, err := db.ListBundles(ctx, input.Query, limit)
		return rowsOf(rows, err, string(domain))
	case "endpoints":
		rows, err := db.ListEndpoints(ctx, input.Query, limit)
		return rowsOf(rows, err, string(domain))
	case "secrets":
		rows, err := db.ListSecrets(ctx, limit)
		return rowsOf(rows, err, string(domain))
	case "maps":
		rows, err := db.ListSourceMaps(ctx, limit)
		return rowsOf(rows, err, string(domain))
	case "routes":
		rows, err := db.ListRoutes(ctx, limit)
		return rowsOf(rows, err, string(domain))
	case "deps":
		rows, err := db.ListBundleDeps(ctx, limit)
		return rowsOf(rows, err, string(domain))
	case "forms":
		rows, err := db.ListForms(ctx, input.Query, limit)
		return rowsOf(rows, err, string(domain))
	case "fields":
		rows, err := db.ListCustomFields(ctx, limit)
		return rowsOf(rows, err, string(domain))
	case "versions":
		rows, err := db.ListTechVersions(ctx, input.Query, limit)
		return rowsOf(rows, err, string(domain))
	case "pulse":
		rows, err := db.ListPulseResults(ctx, input.Query, limit)
		return rowsOf(rows, err, string(domain))
	case "takeover":
		rows, err := db.ListTakeover(ctx, limit)
		return rowsOf(rows, err, string(domain))
	case "ports":
		rows, err := db.ListPorts(ctx, input.Query, limit)
		return rowsOf(rows, err, string(domain))
	case "mail":
		rows, err := db.ListMailFindings(ctx, limit)
		return rowsOf(rows, err, string(domain))
	case "mail_records":
		rows, err := db.ListMailRecords(ctx, input.Query, limit)
		return rowsOf(rows, err, string(domain))
	case "cves":
		rows, err := db.ListCVEs(ctx, limit)
		return rowsOf(rows, err, string(domain))
	case "source_health":
		runID, result := s.latestRunID(ctx, db, domain)
		if result != nil {
			return result, nil, nil
		}
		rows, err := db.ListSourceHealth(ctx, runID, input.Query, limit)
		return rowsOf(rows, err, string(domain))
	case "scope":
		rows, err := db.ListScope(ctx, input.Query, limit)
		return rowsOf(rows, err, string(domain))
	case "researcher_headers":
		rows, err := db.ListResearcherHeaders(ctx, input.Query, limit)
		return rowsOf(rows, err, string(domain))
	case "crawl_health":
		runID, result := s.latestRunID(ctx, db, domain)
		if result != nil {
			return result, nil, nil
		}
		rows, err := db.ListCrawlHealth(ctx, runID, input.Query, limit)
		return rowsOf(rows, err, string(domain))
	case "catch_all":
		runID, result := s.latestRunID(ctx, db, domain)
		if result != nil {
			return result, nil, nil
		}
		rows, err := db.ListCatchAll(ctx, runID, input.Query, limit)
		return rowsOf(rows, err, string(domain))
	case "delta":
		runID, result := s.latestRunID(ctx, db, domain)
		if result != nil {
			return result, nil, nil
		}
		rows, err := db.ListDelta(ctx, runID, input.Kind, input.Query, limit)
		return rowsOf(rows, err, string(domain))
	case "specs":
		rows, err := db.ListSpecs(ctx, input.Query, limit)
		return rowsOf(rows, err, string(domain))
	case "spec_routes":
		rows, err := db.ListSpecRoutes(ctx, input.Query, limit)
		return rowsOf(rows, err, string(domain))
	case "api_versions":
		rows, truncated, err := db.APIVersions(ctx, s.Config.Storage.MaxEvidenceScanRows)
		if err == nil && truncated {
			slog.Warn("api_versions evidence scan truncated", "domain", string(domain),
				"limit", s.Config.Storage.MaxEvidenceScanRows)
		}
		return rowsOf(rows, err, string(domain))
	case "params":
		rows, err := db.ListParams(ctx, input.Query, limit)
		return rowsOf(rows, err, string(domain))
	case "id_shapes":
		rows, err := db.ListIDShapes(ctx, input.Query, limit)
		return rowsOf(rows, err, string(domain))
	case "host_tags":
		rows, err := db.ListHostTags(ctx, input.Query, limit)
		return rowsOf(rows, err, string(domain))
	case "grammar":
		grammar, truncated, err := db.Grammar(ctx, string(domain), s.Config.Storage.MaxEvidenceScanRows)
		if err != nil {
			return failedResult(err, string(domain)), nil, nil
		}
		if truncated {
			slog.Warn("grammar evidence scan truncated", "domain", string(domain),
				"limit", s.Config.Storage.MaxEvidenceScanRows)
		}
		return nil, map[string]any{
			"host_tokens":   grammar.HostTokens,
			"path_prefixes": grammar.PathPrefixes,
			"params":        grammar.Params,
			"id_shapes":     grammar.IDShapes,
		}, nil
	case "resolution":
		rows, err := db.ListResolution(ctx, input.Query, limit)
		return rowsOf(rows, err, string(domain))
	case "headers":
		rows, err := db.ListPageHeaders(ctx, input.Query, limit)
		return rowsOf(rows, err, string(domain))
	case "cookies":
		rows, err := db.ListPageCookies(ctx, input.Query, limit)
		return rowsOf(rows, err, string(domain))
	case "auth_headers":
		rows, err := db.ListAuthHeaders(ctx, input.Query, limit)
		return rowsOf(rows, err, string(domain))
	case "sinks":
		rows, err := db.ListSinks(ctx, input.Query, limit)
		return rowsOf(rows, err, string(domain))
	case "cats":
		rows, err := db.ListCats(ctx, input.Query, limit)
		return rowsOf(rows, err, string(domain))
	case "enum_paths":
		rows, err := db.ListEnumPaths(ctx, input.Query, limit)
		return rowsOf(rows, err, string(domain))
	default:
		return refusedResult(ReasonUnknownSection, string(domain),
			fmt.Sprintf("unknown section %q", input.Section)), nil, nil
	}
}

// latestRunID resolves the target's latest run id, or a refusal result
// when the target has no runs or the read fails. The latest-run
// boilerplate the run-scoped view_target sections share.
func (s *Server) latestRunID(
	ctx context.Context, db *store.DB, domain jobs.Domain,
) (int64, *mcp.CallToolResult) {
	latest, err := db.LatestRun(ctx)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return 0, refusedResult(ReasonNoRuns, string(domain),
				fmt.Sprintf("no runs for %s", domain))
		}
		return 0, failedResult(err, string(domain))
	}
	return latest.ID, nil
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
		return refusedResult(ReasonConfirmRequired, input.Domain,
			"confirm=true is required to delete"), nil, nil
	}
	if strings.EqualFold(input.Domain, "all") {
		domains, err := s.Store.List()
		if err != nil {
			return failedResult(err, ""), nil, nil
		}
		s.Manager.CancelAll()
		for _, domain := range domains {
			// Route through DeleteTarget, not Store.Delete: the manager
			// re-checks the registry under its lock, so a probe racing
			// this loop cannot start a run whose database is deleted
			// under the live writer.
			if err := s.Manager.DeleteTarget(domain); err != nil {
				if s.Logger != nil {
					s.Logger.Error("clear-all delete failed", "domain", domain, "error", err)
				}
				return failedResult(err, domain), nil, nil
			}
		}
		return nil, map[string]any{"deleted": domains}, nil
	}
	domain, err := jobs.NormalizeDomain(input.Domain)
	if err != nil {
		return refusedResult(ReasonInvalidDomain, input.Domain, err.Error()), nil, nil
	}
	if err := s.Manager.DeleteTarget(string(domain)); err != nil {
		return failedResult(err, string(domain)), nil, nil
	}
	return nil, map[string]any{"deleted": []string{string(domain)}}, nil
}
