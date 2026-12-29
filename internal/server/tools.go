// Package server wires the eight MCP tools onto the official Go SDK
// over stdio: scout, list_targets, target_status, view_target, logs,
// log_event, pull_bundles, clear_targets. The model's role: one call
// to start, sliced reads, judgment.
package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/forria64/sever/internal/config"
	"github.com/forria64/sever/internal/jobs"
	"github.com/forria64/sever/internal/query"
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
		Description: preamble + " Read one target evidence view. section is " +
			sectionListText() + " (default summary); host selects one host detail " +
			"row with section hosts; ip selects one IP detail row with section ips; " +
			"group selects one detail group key (identity is selectable on a host " +
			"detail); query filters or searches the selected view; limit caps rows up " +
			"to the shared high cap; cursor pages logs by event id or a selected " +
			"detail group by row offset. Old section names are refused.",
	}, s.viewTarget)

	mcp.AddTool(mcpServer, &mcp.Tool{
		Name: "logs",
		Description: preamble + " Read the target log: server run events " +
			"and agent entries, recent first. Filter by source, run, " +
			"all_runs, phase, scope, target, query, since, and until; cursor " +
			"and limit page the result. The default is every server and agent " +
			"entry across every run; run narrows server rows to one run.",
	}, s.logs)

	mcp.AddTool(mcpServer, &mcp.Tool{
		Name: "log_event",
		Description: preamble + " Append one agent entry to the target log: " +
			"phase, target, event, observed, and optional typed refs. Event " +
			"is one short sentence within the configured event character cap; findings and " +
			"returned data belong in observed. The server assigns id and " +
			"timestamp and derives scope from the accepted scope.",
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
	researcherHeaders := make([]store.ResearcherHeader, 0, len(input.ResearcherHeaders))
	for _, header := range input.ResearcherHeaders {
		researcherHeaders = append(researcherHeaders, store.ResearcherHeader{
			Name: header.Name, Value: header.Value,
		})
	}
	// Validation happens inside Spawn after the active-run short-circuit,
	// so duplicate calls ignore new arguments while a new run refuses
	// malformed scope or headers before starting anything.
	result, err := s.Manager.Spawn(ctx, s.Runner, string(normalized),
		input.InScope, input.OutOfScope, researcherHeaders)
	if err != nil {
		switch {
		case errors.Is(err, jobs.ErrInvalidScope):
			return refusedResult(ReasonInvalidScope, input.Domain, err.Error()), scoutOutput{}, nil
		case errors.Is(err, jobs.ErrInvalidHeaders):
			return refusedResult(ReasonInvalidHeaders, input.Domain, err.Error()), scoutOutput{}, nil
		default:
			return failedResult(err, string(normalized)), scoutOutput{}, nil
		}
	}
	status := "started"
	if result.Existing {
		status = "existing"
	}
	return nil, scoutOutput{
		Domain: string(result.Domain),
		RunID:  result.RunID,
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

// viewTargetInput picks one of the four shared detail views.
type viewTargetInput struct {
	Domain  string `json:"domain" jsonschema:"the target domain"`
	Section string `json:"section,omitempty" jsonschema:"view: hosts, ips, summary, or logs"`
	Host    string `json:"host,omitempty" jsonschema:"host detail selector for hosts"`
	IP      string `json:"ip,omitempty" jsonschema:"ip detail selector for ips"`
	Group   string `json:"group,omitempty" jsonschema:"detail group key for hosts or ips"`
	Query   string `json:"query,omitempty" jsonschema:"optional substring search"`
	Cursor  int64  `json:"cursor,omitempty" jsonschema:"last seen event id for logs, or row offset for a selected detail group"`
	Limit   int    `json:"limit,omitempty" jsonschema:"row cap, up to the high cap"`
}

func sectionListText() string {
	names := make([]string, 0, len(query.Sections()))
	for _, spec := range query.Sections() {
		names = append(names, spec.Name)
	}
	return strings.Join(names, ", ")
}

// viewTargetOutput is the typed envelope for one shared detail view.
type viewTargetOutput struct {
	Summary *query.SummaryView `json:"summary,omitempty"`
	Hosts   *query.HostList    `json:"hosts,omitempty"`
	Host    *query.HostDetail  `json:"host,omitempty"`
	IPs     *query.IPList      `json:"ips,omitempty"`
	IP      *query.IPDetail    `json:"ip,omitempty"`
	Logs    *query.LogsView    `json:"logs,omitempty"`
}

func (s *Server) viewTarget(
	ctx context.Context, _ *mcp.CallToolRequest, input viewTargetInput,
) (*mcp.CallToolResult, viewTargetOutput, error) {
	domain, err := jobs.NormalizeDomain(input.Domain)
	if err != nil {
		return refusedResult(ReasonInvalidDomain, input.Domain, err.Error()), viewTargetOutput{}, nil
	}
	section := strings.TrimSpace(input.Section)
	if section == "" {
		section = "summary"
	}
	spec, ok := query.LookupSection(section)
	if !ok {
		return refusedResult(ReasonUnknownSection, string(domain),
			fmt.Sprintf("unknown section %q (use %s)", input.Section, sectionListText())), viewTargetOutput{}, nil
	}
	if input.Query != "" && !spec.SupportsQuery {
		return refusedResult(ReasonInvalidInput, string(domain),
			"query is not supported by this section"), viewTargetOutput{}, nil
	}
	if input.Host != "" && !spec.SupportsHost {
		return refusedResult(ReasonInvalidInput, string(domain),
			"host is not supported by this section"), viewTargetOutput{}, nil
	}
	if input.IP != "" && !spec.SupportsIP {
		return refusedResult(ReasonInvalidInput, string(domain),
			"ip is not supported by this section"), viewTargetOutput{}, nil
	}
	if input.Group != "" && !spec.SupportsGroup {
		return refusedResult(ReasonInvalidInput, string(domain),
			"group is not supported by this section"), viewTargetOutput{}, nil
	}
	if input.Cursor != 0 && !spec.SupportsCursor {
		return refusedResult(ReasonInvalidInput, string(domain),
			"cursor is not supported by this section"), viewTargetOutput{}, nil
	}
	if input.Limit != 0 && !spec.SupportsLimit {
		return refusedResult(ReasonInvalidInput, string(domain),
			"limit is not supported by this section"), viewTargetOutput{}, nil
	}
	if input.Host != "" && input.IP != "" {
		return refusedResult(ReasonInvalidInput, string(domain),
			"host and ip cannot both be set"), viewTargetOutput{}, nil
	}
	if input.Host != "" && section != "hosts" {
		return refusedResult(ReasonInvalidInput, string(domain),
			"host detail requires section hosts"), viewTargetOutput{}, nil
	}
	if input.IP != "" && section != "ips" {
		return refusedResult(ReasonInvalidInput, string(domain),
			"ip detail requires section ips"), viewTargetOutput{}, nil
	}
	if input.Group != "" && input.Host == "" && input.IP == "" {
		return refusedResult(ReasonInvalidInput, string(domain),
			"group requires a host or ip detail selector"), viewTargetOutput{}, nil
	}
	if input.Query != "" && (input.Host != "" || input.IP != "") {
		return refusedResult(ReasonInvalidInput, string(domain),
			"query cannot be combined with host or ip detail"), viewTargetOutput{}, nil
	}
	if input.Cursor != 0 && section != "logs" && input.Host == "" && input.IP == "" {
		return refusedResult(ReasonInvalidInput, string(domain),
			"cursor requires a host or ip detail selector"), viewTargetOutput{}, nil
	}
	if input.Cursor != 0 && input.Group == "" && (input.Host != "" || input.IP != "") {
		return refusedResult(ReasonInvalidInput, string(domain),
			"cursor requires a detail group selector"), viewTargetOutput{}, nil
	}
	if input.Limit < 0 || input.Cursor < 0 {
		return refusedResult(ReasonInvalidInput, string(domain),
			"limit and cursor must not be negative"), viewTargetOutput{}, nil
	}
	reader := query.New(s.Store, query.OptionsFromConfig(s.Config))
	reader.SetStatusProvider(jobs.QueryStatus{Manager: s.Manager})
	target, err := reader.OpenReadOnly(ctx, string(domain))
	if err != nil {
		if errors.Is(err, query.ErrNoStoredTarget) {
			return refusedResult(ReasonNoRuns, string(domain),
				fmt.Sprintf("no stored target for %s", domain)), viewTargetOutput{}, nil
		}
		return failedResult(err, string(domain)), viewTargetOutput{}, nil
	}
	defer func() { _ = target.Close() }()

	result, err := target.Section(ctx, section, query.SectionParams{
		Query: input.Query, Host: input.Host, IP: input.IP, Group: input.Group,
		Cursor: input.Cursor, Limit: input.Limit,
	})
	if err != nil {
		switch {
		case errors.Is(err, query.ErrUnknownSection):
			return refusedResult(ReasonUnknownSection, string(domain),
				fmt.Sprintf("unknown section %q (use %s)", input.Section, sectionListText())), viewTargetOutput{}, nil
		case errors.Is(err, query.ErrUnknownGroup):
			return refusedResult(ReasonInvalidDetailGroup, string(domain), err.Error()), viewTargetOutput{}, nil
		case errors.Is(err, query.ErrRecordNotFound):
			return refusedResult(ReasonNotFound, string(domain), err.Error()), viewTargetOutput{}, nil
		case errors.Is(err, query.ErrInvalidHost), errors.Is(err, query.ErrInvalidIP):
			return refusedResult(ReasonInvalidInput, string(domain), err.Error()), viewTargetOutput{}, nil
		default:
			return failedResult(err, string(domain)), viewTargetOutput{}, nil
		}
	}
	return nil, viewTargetOutput{
		Summary: result.Summary, Hosts: result.Hosts, Host: result.Host,
		IPs: result.IPs, IP: result.IP, Logs: result.Logs,
	}, nil
}

// clearTargetsOutput is the typed envelope for target deletion.
type clearTargetsOutput struct {
	Deleted []string `json:"deleted"`
}

// clearTargetsInput deletes one or all targets.
type clearTargetsInput struct {
	Domain  string `json:"domain" jsonschema:"target domain, or 'all'"`
	Confirm bool   `json:"confirm" jsonschema:"must be true to delete"`
}

func (s *Server) clearTargets(
	_ context.Context, _ *mcp.CallToolRequest, input clearTargetsInput,
) (*mcp.CallToolResult, clearTargetsOutput, error) {
	if !input.Confirm {
		return refusedResult(ReasonConfirmRequired, input.Domain,
			"confirm=true is required to delete"), clearTargetsOutput{}, nil
	}
	if strings.EqualFold(input.Domain, "all") {
		domains, err := s.Manager.DeleteAll()
		if err != nil {
			if s.Logger != nil {
				s.Logger.Error("clear-all delete failed", "error", err)
			}
			return failedResult(err, ""), clearTargetsOutput{}, nil
		}
		return nil, clearTargetsOutput{Deleted: domains}, nil
	}
	domain, err := jobs.NormalizeDomain(input.Domain)
	if err != nil {
		return refusedResult(ReasonInvalidDomain, input.Domain, err.Error()), clearTargetsOutput{}, nil
	}
	if err := s.Manager.DeleteTarget(string(domain)); err != nil {
		return failedResult(err, string(domain)), clearTargetsOutput{}, nil
	}
	return nil, clearTargetsOutput{Deleted: []string{string(domain)}}, nil
}
