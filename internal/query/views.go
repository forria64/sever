package query

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"sort"
	"strings"

	"github.com/forria64/sever/internal/scope"
	"github.com/forria64/sever/internal/store"
)

// DeltaClass is the shared latest-run delta classification.
type DeltaClass string

const (
	DeltaNone    DeltaClass = "none"
	DeltaNew     DeltaClass = "new"
	DeltaChanged DeltaClass = "changed"
)

func mergeDelta(current, next DeltaClass) DeltaClass {
	if next == DeltaNew || current == DeltaNew {
		return DeltaNew
	}
	if next == DeltaChanged || current == DeltaChanged {
		return DeltaChanged
	}
	return DeltaNone
}

func classForKind(kind string) DeltaClass {
	if strings.Contains(kind, "changed") {
		return DeltaChanged
	}
	return DeltaNew
}

// Scope verdicts shared by Hosts and IPs inventory rows.
const (
	ScopeInScope    = "in-scope"
	ScopeOutOfScope = "out-of-scope"
)

// HostRow is one row of the Hosts table.
type HostRow struct {
	Domain     string     `json:"domain"`
	Class      string     `json:"class,omitempty"`
	Resolution string     `json:"resolution,omitempty"`
	IPs        []string   `json:"ips,omitempty"`
	Sources    []string   `json:"sources,omitempty"`
	External   bool       `json:"external"`
	Scope      string     `json:"scope"`
	Delta      DeltaClass `json:"delta"`
}

// RowView is one detail page evidence row.
type RowView struct {
	Values map[string]string `json:"values"`
	URL    string            `json:"url,omitempty"`
	Delta  DeltaClass        `json:"delta"`
}

// GroupView is one host/IP detail group.
type GroupView struct {
	Key        string    `json:"key"`
	Name       string    `json:"name"`
	Rows       []RowView `json:"rows"`
	Total      int       `json:"total"`
	Skipped    int       `json:"skipped"`
	Truncated  bool      `json:"truncated,omitempty"`
	NextCursor *int      `json:"next_cursor,omitempty"`
}

// DetailOptions selects one detail group and its row window.
type DetailOptions struct {
	Group  string
	Limit  int
	Cursor int
}

// HostList is the bounded Hosts table result.
type HostList struct {
	Rows           []HostRow `json:"rows"`
	Total          int       `json:"total"`
	Truncated      bool      `json:"truncated"`
	DeltaTruncated bool      `json:"delta_truncated,omitempty"`
	Limit          int       `json:"limit"`
}

// HostDetail is one host's scrollable detail payload.
type HostDetail struct {
	Host           HostRow     `json:"host"`
	Groups         []GroupView `json:"groups"`
	Truncated      bool        `json:"truncated,omitempty"`
	DeltaTruncated bool        `json:"delta_truncated,omitempty"`
}

// IPRow is one row of the IPs table.
type IPRow struct {
	IP      string     `json:"ip"`
	PTR     string     `json:"ptr,omitempty"`
	ASN     int        `json:"asn,omitempty"`
	ASNName string     `json:"asn_name,omitempty"`
	Prefix  string     `json:"prefix,omitempty"`
	Country string     `json:"country,omitempty"`
	Proxied bool       `json:"proxied"`
	Hosting string     `json:"hosting,omitempty"`
	Hosts   []string   `json:"hosts,omitempty"`
	Scope   string     `json:"scope"`
	Ports   int        `json:"ports"`
	Crawl   string     `json:"crawl,omitempty"`
	Delta   DeltaClass `json:"delta"`
}

// IPList is the bounded IPs table result.
type IPList struct {
	Rows           []IPRow `json:"rows"`
	Total          int     `json:"total"`
	Truncated      bool    `json:"truncated"`
	DeltaTruncated bool    `json:"delta_truncated,omitempty"`
	Limit          int     `json:"limit"`
}

// IPDetail is one IP's scrollable detail payload.
type IPDetail struct {
	IP             IPRow       `json:"ip"`
	Groups         []GroupView `json:"groups"`
	Truncated      bool        `json:"truncated,omitempty"`
	DeltaTruncated bool        `json:"delta_truncated,omitempty"`
}

// RunView is the latest run row shown in Summary and run-aware views.
type RunView struct {
	ID         int64  `json:"id"`
	State      string `json:"state"`
	Stage      string `json:"stage"`
	StartedAt  string `json:"started_at"`
	FinishedAt string `json:"finished_at,omitempty"`
}

// SummaryView is the target-level summary payload.
type SummaryView struct {
	Domain                string                   `json:"domain"`
	Apex                  string                   `json:"apex"`
	ResearcherHeaders     []store.ResearcherHeader `json:"researcher_headers"`
	Scope                 []store.ScopeEntry       `json:"scope"`
	ScopeImplicitDefault  bool                     `json:"scope_implicit_default"`
	Run                   *RunView                 `json:"run,omitempty"`
	Counts                EvidenceCounts           `json:"counts"`
	CountsTruncated       bool                     `json:"counts_truncated,omitempty"`
	DeltaCounts           []store.DeltaKindCount   `json:"delta_counts"`
	MailFindings          []store.MailFinding      `json:"mail_findings"`
	MailRecords           []store.MailRecord       `json:"mail_records"`
	CatchAll              []store.CatchAll         `json:"catch_all"`
	Cats                  []store.CatRow           `json:"cats"`
	Truncated             bool                     `json:"truncated,omitempty"`
}

// EvidenceCounts is the in-scope evidence count set for Summary.
type EvidenceCounts struct {
	Hosts     int `json:"hosts"`
	IPs       int `json:"ips"`
	URLs      int `json:"urls"`
	Endpoints int `json:"endpoints"`
	Secrets   int `json:"secrets"`
	Specs     int `json:"specs"`
	CVEs      int `json:"cves"`
}

// LogsView is one page of all-run logs shared by both log surfaces.
type LogsView struct {
	Events     []store.LogEvent `json:"events"`
	NextCursor *int64           `json:"next_cursor"`
	Truncated  bool             `json:"truncated"`
}

func (t *Target) viewLimit(limit int) int {
	max := t.options.maxSectionRecords()
	if limit <= 0 {
		if t.options.DefaultViewLimit > 0 && t.options.DefaultViewLimit < max {
			return t.options.DefaultViewLimit
		}
		return max
	}
	if limit > max {
		return max
	}
	return limit
}

func (t *Target) maxViewRows() int {
	return t.options.maxSectionRecords()
}

// LatestRun returns the latest run row with live state applied, or nil
// when the target has no runs.
func (t *Target) LatestRun(ctx context.Context) (*store.Run, error) {
	return t.latestRun(ctx)
}

func (t *Target) latestRun(ctx context.Context) (*store.Run, error) {
	run, err := t.db.LatestRun(ctx)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if t.status != nil {
		if live, liveErr := t.status.LiveRunStatus(ctx, t.domain); liveErr == nil &&
			live.RunID == run.ID && live.State != "" {
			run.State = live.State
		}
	}
	return &run, nil
}

func (t *Target) latestRunIDIfAny(ctx context.Context) (int64, bool, error) {
	run, err := t.db.LatestRun(ctx)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	return run.ID, true, nil
}

func (t *Target) deltaMaps(ctx context.Context) (int64, map[string]DeltaClass, map[string]DeltaClass, bool, error) {
	runID, ok, err := t.latestRunIDIfAny(ctx)
	if err != nil || !ok {
		return 0, map[string]DeltaClass{}, map[string]DeltaClass{}, false, err
	}
	max := t.maxViewRows()
	rows, err := t.db.ListDelta(ctx, runID, "", "", max+1)
	if err != nil {
		return 0, nil, nil, false, err
	}
	truncated := len(rows) > max
	if truncated {
		rows = rows[:max]
	}
	hosts := map[string]DeltaClass{}
	ips := map[string]DeltaClass{}
	for _, row := range rows {
		applyEntityDelta(row, classForKind(row.Kind), hosts, ips)
	}
	return runID, hosts, ips, truncated, nil
}

// applyEntityDelta maps only entity-level delta branches to inventory
// rows; child evidence kinds never mark their parent entity as new or
// changed.
func applyEntityDelta(row store.DeltaRow, class DeltaClass, hosts, ips map[string]DeltaClass) {
	switch row.Kind {
	case "subdomain", "live":
		if host := normalizeHost(row.Key); host != "" {
			hosts[host] = mergeDelta(hosts[host], class)
		}
	case "ip_new", "ip_changed":
		if addr, err := netip.ParseAddr(strings.TrimSpace(row.Key)); err == nil {
			ips[addr.String()] = mergeDelta(ips[addr.String()], class)
		}
	}
}

func normalizeHost(raw string) string {
	value := strings.ToLower(strings.TrimSpace(raw))
	value = strings.Trim(value, ".,;:()[]{}<>\"'")
	value = strings.TrimSuffix(value, ".")
	if value == "" || len(value) > 253 || strings.ContainsAny(value, " \\/@#%") {
		return ""
	}
	if _, err := netip.ParseAddr(value); err == nil {
		return ""
	}
	if strings.Contains(value, "..") {
		return ""
	}
	labels := strings.Split(value, ".")
	if len(labels) == 0 {
		return ""
	}
	for _, label := range labels {
		if label == "" || len(label) > 63 {
			return ""
		}
		for _, r := range label {
			if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
				continue
			}
			if r > 127 {
				continue
			}
			return ""
		}
	}
	return value
}

func isExternalHost(host, apex string) bool {
	apex = strings.ToLower(strings.TrimSpace(apex))
	host = strings.ToLower(strings.TrimSpace(host))
	if host == apex {
		return false
	}
	return !strings.HasSuffix(host, "."+apex)
}

func (t *Target) scopeMatcher(ctx context.Context) (scope.Matcher, error) {
	entries, err := t.db.ListAllScope(ctx)
	if err != nil {
		return scope.Matcher{}, err
	}
	includes := make([]string, 0, len(entries))
	excludes := make([]string, 0, len(entries))
	for _, entry := range entries {
		if strings.EqualFold(entry.Mode, string(scope.ModeExclude)) {
			excludes = append(excludes, entry.Entry)
		} else {
			includes = append(includes, entry.Entry)
		}
	}
	matcher, err := scope.Parse(includes, excludes, t.domain)
	if err != nil {
		return scope.Matcher{}, fmt.Errorf("restoring scope for %s: %w", t.domain, err)
	}
	return matcher, nil
}

func hostScopeVerdict(host string, ips []string, matcher scope.Matcher) string {
	if !matcher.MatchesHost(host) {
		return ScopeOutOfScope
	}
	if len(ips) > 0 {
		addrs := make([]netip.Addr, 0, len(ips))
		for _, raw := range ips {
			if addr, err := netip.ParseAddr(raw); err == nil {
				addrs = append(addrs, addr)
			}
		}
		if matcher.ExcludesIPs(addrs) {
			return ScopeOutOfScope
		}
	}
	return ScopeInScope
}

func ipScopeVerdict(row store.IPInventoryRow, matcher scope.Matcher) string {
	addr, err := netip.ParseAddr(row.IP)
	if err != nil {
		return ScopeOutOfScope
	}
	if matcher.ExcludesIP(addr) {
		return ScopeOutOfScope
	}
	if matcher.MatchesIP(addr) {
		return ScopeInScope
	}
	for _, host := range row.Hosts {
		if matcher.MatchesHost(host) {
			return ScopeInScope
		}
	}
	for _, owner := range row.DNSOwners {
		if matcher.MatchesHost(owner) {
			return ScopeInScope
		}
	}
	return ScopeOutOfScope
}

// Hosts returns the bounded Hosts inventory including structured orphan hosts.
func (t *Target) Hosts(ctx context.Context, query string, limit int) (HostList, error) {
	limit = t.viewLimit(limit)
	all, deltaTruncated, err := t.inScopeHostRows(ctx, query)
	if err != nil {
		return HostList{}, err
	}
	total := len(all)
	if len(all) > limit {
		all = all[:limit]
	}
	return HostList{
		Rows: all, Total: total, Truncated: total > limit,
		DeltaTruncated: deltaTruncated, Limit: limit,
	}, nil
}

func (t *Target) inScopeHostRows(ctx context.Context, query string) ([]HostRow, bool, error) {
	runID, hostDelta, _, deltaTruncated, err := t.deltaMaps(ctx)
	if err != nil {
		return nil, false, err
	}
	matcher, err := t.scopeMatcher(ctx)
	if err != nil {
		return nil, false, err
	}
	canonical, err := t.db.HostInventoryRows(ctx, 0)
	if err != nil {
		return nil, false, err
	}
	rowMap := map[string]*HostRow{}
	signals := map[string]string{}
	for _, item := range canonical {
		host := normalizeHost(item.Hostname)
		if host == "" {
			continue
		}
		signals[host] = item.GateSignal
		row := &HostRow{
			Domain: host, Class: item.GateClass, Resolution: item.Resolution,
			IPs: append([]string(nil), item.IPs...), Sources: append([]string(nil), item.Sources...),
			External: isExternalHost(host, t.domain),
		}
		if runID != 0 && (item.FirstRunID == runID || item.LiveRunID == runID) {
			row.Delta = DeltaNew
		}
		if item.LiveRunID == runID && runID != 0 {
			row.Delta = mergeDelta(row.Delta, DeltaNew)
		}
		rowMap[host] = row
	}
	observed, err := t.db.ObservedHostValues(ctx)
	if err != nil {
		return nil, false, err
	}
	observedSources := map[string]map[string]bool{}
	for _, item := range observed {
		host := normalizeHost(item.Value)
		if host == "" || !strings.Contains(host, ".") {
			continue
		}
		if observedSources[host] == nil {
			observedSources[host] = map[string]bool{}
		}
		observedSources[host][item.Source] = true
		if rowMap[host] == nil {
			rowMap[host] = &HostRow{
				Domain: host, External: isExternalHost(host, t.domain),
				Sources: []string{item.Source},
			}
		}
	}
	for host, sources := range observedSources {
		row := rowMap[host]
		if row.Class == "" {
			row.Class = "orphan"
		}
		seen := map[string]bool{}
		for _, source := range row.Sources {
			seen[source] = true
		}
		for source := range sources {
			if !seen[source] {
				row.Sources = append(row.Sources, source)
				seen[source] = true
			}
		}
		sort.Strings(row.Sources)
	}
	for host, row := range rowMap {
		row.Scope = hostScopeVerdict(host, row.IPs, matcher)
	}
	for host, class := range hostDelta {
		if row := rowMap[host]; row != nil {
			row.Delta = mergeDelta(row.Delta, class)
		}
	}
	needle := strings.ToLower(strings.TrimSpace(query))
	var detailMatches map[string]bool
	if needle != "" {
		detailMatches, err = t.db.HostSearchMatches(ctx, needle)
		if err != nil {
			return nil, false, err
		}
	}
	all := make([]HostRow, 0, len(rowMap))
	for _, row := range rowMap {
		if row.Scope == ScopeOutOfScope {
			continue
		}
		if needle != "" {
			haystack := strings.ToLower(row.Domain + " " + row.Class + " " + row.Scope + " " +
				signals[row.Domain] + " " + row.Resolution + " " +
				strings.Join(row.Sources, " ") + " " + strings.Join(row.IPs, " "))
			if !strings.Contains(haystack, needle) && !detailMatches[row.Domain] {
				continue
			}
		}
		if row.Delta == "" {
			row.Delta = DeltaNone
		}
		all = append(all, *row)
	}
	sort.Slice(all, func(i, j int) bool { return all[i].Domain < all[j].Domain })
	return all, deltaTruncated, nil
}

// HostDetail returns grouped host evidence including bundles and CVE origins.
func (t *Target) HostDetail(ctx context.Context, host string, opts DetailOptions) (HostDetail, error) {
	normalized := normalizeHost(host)
	if normalized == "" {
		return HostDetail{}, fmt.Errorf("%w: %q", ErrInvalidHost, host)
	}
	runID, hostDelta, _, deltaTruncated, err := t.deltaMaps(ctx)
	if err != nil {
		return HostDetail{}, err
	}
	matcher, err := t.scopeMatcher(ctx)
	if err != nil {
		return HostDetail{}, err
	}
	hostRow := HostRow{
		Domain: normalized, External: isExternalHost(normalized, t.domain),
		Scope: hostScopeVerdict(normalized, nil, matcher), Delta: DeltaNone,
	}
	identity, err := findCanonicalHost(ctx, t, normalized)
	if err != nil {
		return HostDetail{}, err
	}
	found := identity.Hostname != ""
	var orphanSources []string
	if !found {
		orphanSources, found, err = t.observedHostSources(ctx, normalized)
		if err != nil {
			return HostDetail{}, err
		}
	}
	if !found {
		return HostDetail{}, fmt.Errorf("%w: %s", ErrRecordNotFound, normalized)
	}
	if row := identity; row.Hostname != "" {
		hostRow.Class = row.GateClass
		hostRow.Resolution = row.Resolution
		hostRow.IPs = append([]string(nil), row.IPs...)
		hostRow.Sources = append([]string(nil), row.Sources...)
		hostRow.Scope = hostScopeVerdict(normalized, row.IPs, matcher)
		if runID != 0 && (row.FirstRunID == runID || row.LiveRunID == runID) {
			hostRow.Delta = DeltaNew
		}
	} else {
		hostRow.Class = "orphan"
		hostRow.Sources = orphanSources
	}
	if class := hostDelta[normalized]; class != "" {
		hostRow.Delta = mergeDelta(hostRow.Delta, class)
	}
	limit := t.detailLimit(opts.Limit, opts.Group != "")
	var groups []GroupView
	if opts.Group == "" || opts.Group == "identity" {
		signal := ""
		if identity.Hostname != "" {
			signal = identity.GateSignal
		}
		identityValues := map[string]string{
			"Host": normalized, "Class": hostRow.Class, "Signal": signal,
			"Resolution": hostRow.Resolution, "Sources": strings.Join(hostRow.Sources, ", "),
			"IPs": strings.Join(hostRow.IPs, ", "),
		}
		groups = append(groups, GroupView{
			Key: "identity", Name: "Identity", Rows: []RowView{{Values: identityValues, Delta: hostRow.Delta}},
			Total: 1,
		})
	}
	detail := HostDetail{Host: hostRow, DeltaTruncated: deltaTruncated}
	if opts.Group == "" || opts.Group == "changes" {
		deltaRows, deltaErr := t.db.HostDeltaRows(ctx, runID, normalized, 0)
		if deltaErr != nil {
			return HostDetail{}, deltaErr
		}
		cursor := 0
		if opts.Group == "changes" {
			cursor = opts.Cursor
		}
		changes := buildChangesGroup(deltaRows, limit, cursor)
		if len(changes.Rows) > 0 || opts.Group == "changes" {
			groups = append(groups, changes)
			if changes.Truncated {
				detail.Truncated = true
			}
		}
	}
	if opts.Group != "changes" && opts.Group != "identity" {
		storeGroups, err := t.db.HostDetailGroups(ctx, normalized, store.DetailQuery{
			Group: opts.Group, Limit: limit, Cursor: opts.Cursor,
		})
		if errors.Is(err, store.ErrUnknownDetailGroup) {
			return HostDetail{}, fmt.Errorf("%w: %q", ErrUnknownGroup, opts.Group)
		}
		if err != nil {
			return HostDetail{}, err
		}
		for _, group := range storeGroups {
			view := groupViewFromStore(group, runID, opts.Cursor, opts.Group != "")
			if view.Truncated {
				detail.Truncated = true
			}
			groups = append(groups, view)
		}
	}
	detail.Groups = groups
	return detail, nil
}

func (t *Target) detailLimit(limit int, selected bool) int {
	max := t.maxViewRows()
	if limit <= 0 {
		if selected {
			if t.options.DefaultViewLimit > 0 && t.options.DefaultViewLimit < max {
				return t.options.DefaultViewLimit
			}
			return max
		}
		if t.options.DefaultDetailGroupLimit > 0 && t.options.DefaultDetailGroupLimit < max {
			return t.options.DefaultDetailGroupLimit
		}
		return max
	}
	if limit > max {
		return max
	}
	return limit
}

func (t *Target) observedHostSources(ctx context.Context, host string) ([]string, bool, error) {
	values, err := t.db.ObservedHostValues(ctx)
	if err != nil {
		return nil, false, err
	}
	seen := map[string]bool{}
	var sources []string
	for _, item := range values {
		if normalizeHost(item.Value) != host {
			continue
		}
		if !seen[item.Source] {
			seen[item.Source] = true
			sources = append(sources, item.Source)
		}
	}
	sort.Strings(sources)
	return sources, len(sources) > 0, nil
}

func groupViewFromStore(group store.DetailGroup, runID int64, cursor int, selected bool) GroupView {
	view := GroupView{
		Key: group.Key, Name: group.Name, Total: group.Total, Skipped: group.Skipped,
		Truncated: group.Truncated,
	}
	for _, row := range group.Rows {
		delta := DeltaNone
		if runID != 0 {
			if row.FirstRunID == runID {
				delta = DeltaNew
			} else if row.LastChangedRunID == runID {
				delta = DeltaChanged
			}
		}
		view.Rows = append(view.Rows, RowView{
			Values: row.Values, URL: groupRowURL(row.Values), Delta: delta,
		})
	}
	if selected && cursor+len(view.Rows) < group.Total {
		next := cursor + len(view.Rows)
		view.NextCursor = &next
	}
	return view
}

func buildChangesGroup(rows []store.DeltaRow, limit, cursor int) GroupView {
	total := len(rows)
	start := cursor
	if start < 0 {
		start = 0
	}
	if start > total {
		start = total
	}
	end := total
	if limit > 0 && start+limit < end {
		end = start + limit
	}
	view := GroupView{Key: "changes", Name: "Changes", Total: total}
	for _, row := range rows[start:end] {
		view.Rows = append(view.Rows, RowView{
			Values: map[string]string{"Kind": row.Kind, "Key": row.Key, "Detail": row.Detail},
			Delta:  classForKind(row.Kind),
		})
	}
	view.Skipped = total - end
	if view.Skipped < 0 {
		view.Skipped = 0
	}
	view.Truncated = view.Skipped > 0
	if end < total {
		next := end
		view.NextCursor = &next
	}
	return view
}

func findCanonicalHost(ctx context.Context, t *Target, host string) (store.HostInventoryRow, error) {
	rows, err := t.db.HostInventoryRows(ctx, 0)
	if err != nil {
		return store.HostInventoryRow{}, err
	}
	for _, row := range rows {
		if normalizeHost(row.Hostname) == host {
			return row, nil
		}
	}
	return store.HostInventoryRow{}, nil
}

func groupRowURL(values map[string]string) string {
	for _, key := range []string{"URL", "BundleURL", "SpecURL", "EvidenceURL", "PageURL", "SourceURL"} {
		if raw := strings.TrimSpace(values[key]); raw != "" {
			if parsed, err := url.Parse(raw); err == nil &&
				(parsed.Scheme == "http" || parsed.Scheme == "https") && parsed.Host != "" {
				return raw
			}
		}
	}
	return ""
}

func ipRowFromInventory(
	item store.IPInventoryRow, matcher scope.Matcher, runID int64, ipDelta map[string]DeltaClass,
) IPRow {
	row := IPRow{
		IP: item.IP, PTR: item.PTR, ASN: item.ASN, ASNName: item.ASNName,
		Prefix: item.Prefix, Country: item.Country, Proxied: item.Proxied,
		Hosting: item.Hosting, Hosts: item.Hosts, Scope: ipScopeVerdict(item, matcher),
		Ports: item.PortCount, Crawl: item.CrawlOutcome, Delta: DeltaNone,
	}
	if runID != 0 {
		if item.FirstRunID == runID {
			row.Delta = DeltaNew
		} else if item.LastChangedRunID == runID {
			row.Delta = DeltaChanged
		}
	}
	if class := ipDelta[row.IP]; class != "" {
		row.Delta = mergeDelta(row.Delta, class)
	}
	return row
}

// IPs returns the full known-IP inventory up to the shared cap.
func (t *Target) IPs(ctx context.Context, query string, limit int) (IPList, error) {
	limit = t.viewLimit(limit)
	all, deltaTruncated, err := t.inScopeIPRows(ctx, query)
	if err != nil {
		return IPList{}, err
	}
	total := len(all)
	if len(all) > limit {
		all = all[:limit]
	}
	return IPList{
		Rows: all, Total: total, Truncated: total > limit,
		DeltaTruncated: deltaTruncated, Limit: limit,
	}, nil
}

func (t *Target) inScopeIPRows(ctx context.Context, query string) ([]IPRow, bool, error) {
	runID, _, ipDelta, deltaTruncated, err := t.deltaMaps(ctx)
	if err != nil {
		return nil, false, err
	}
	rows, err := t.db.IPInventoryRows(ctx, 0)
	if err != nil {
		return nil, false, err
	}
	matcher, err := t.scopeMatcher(ctx)
	if err != nil {
		return nil, false, err
	}
	needle := strings.ToLower(strings.TrimSpace(query))
	var detailMatches map[string]bool
	if needle != "" {
		detailMatches, err = t.db.IPSearchMatches(ctx, needle)
		if err != nil {
			return nil, false, err
		}
	}
	all := make([]IPRow, 0, len(rows))
	for _, item := range rows {
		row := ipRowFromInventory(item, matcher, runID, ipDelta)
		if row.Scope == ScopeOutOfScope {
			continue
		}
		if needle != "" {
			haystack := strings.ToLower(strings.Join([]string{
				row.IP, row.PTR, row.ASNName, fmt.Sprintf("%d", row.ASN), row.Prefix,
				row.Country, row.Hosting, fmt.Sprintf("%t", row.Proxied), row.Scope,
				fmt.Sprintf("%d", row.Ports), strings.Join(row.Hosts, " "),
			}, " "))
			if !strings.Contains(haystack, needle) && !detailMatches[row.IP] {
				continue
			}
		}
		all = append(all, row)
	}
	sort.Slice(all, func(i, j int) bool { return all[i].IP < all[j].IP })
	return all, deltaTruncated, nil
}

// IPDetail returns grouped IP evidence including crawl history and CVEs.
func (t *Target) IPDetail(ctx context.Context, ip string, opts DetailOptions) (IPDetail, error) {
	ip = strings.TrimSpace(ip)
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return IPDetail{}, fmt.Errorf("%w: %q", ErrInvalidIP, ip)
	}
	ip = addr.String()
	runID, _, ipDelta, deltaTruncated, err := t.deltaMaps(ctx)
	if err != nil {
		return IPDetail{}, err
	}
	matcher, err := t.scopeMatcher(ctx)
	if err != nil {
		return IPDetail{}, err
	}
	rows, err := t.db.IPInventoryRows(ctx, 0)
	if err != nil {
		return IPDetail{}, err
	}
	var ipRow IPRow
	found := false
	for _, item := range rows {
		if item.IP != ip {
			continue
		}
		ipRow = ipRowFromInventory(item, matcher, runID, ipDelta)
		found = true
		break
	}
	if !found {
		return IPDetail{}, fmt.Errorf("%w: %s", ErrRecordNotFound, ip)
	}
	limit := t.detailLimit(opts.Limit, opts.Group != "")
	detail := IPDetail{IP: ipRow, DeltaTruncated: deltaTruncated}
	var storeViews []GroupView
	if opts.Group != "changes" {
		storeGroups, err := t.db.IPDetailGroups(ctx, ip, store.DetailQuery{
			Group: opts.Group, Limit: limit, Cursor: opts.Cursor,
		})
		if errors.Is(err, store.ErrUnknownDetailGroup) {
			return IPDetail{}, fmt.Errorf("%w: %q", ErrUnknownGroup, opts.Group)
		}
		if err != nil {
			return IPDetail{}, err
		}
		for _, group := range storeGroups {
			storeViews = append(storeViews, groupViewFromStore(group, runID, opts.Cursor, opts.Group != ""))
		}
	}
	var changes GroupView
	hasChanges := false
	if opts.Group == "" || opts.Group == "changes" {
		deltaRows, deltaErr := t.db.IPDeltaRows(ctx, runID, ip, 0)
		if deltaErr != nil {
			return IPDetail{}, deltaErr
		}
		cursor := 0
		if opts.Group == "changes" {
			cursor = opts.Cursor
		}
		changes = buildChangesGroup(deltaRows, limit, cursor)
		hasChanges = len(changes.Rows) > 0 || opts.Group == "changes"
	}
	if opts.Group == "changes" {
		detail.Groups = []GroupView{changes}
		if changes.Truncated {
			detail.Truncated = true
		}
		return detail, nil
	}
	inserted := false
	for _, view := range storeViews {
		if view.Truncated {
			detail.Truncated = true
		}
		detail.Groups = append(detail.Groups, view)
		if !inserted && hasChanges && view.Key == "attribution" {
			detail.Groups = append(detail.Groups, changes)
			if changes.Truncated {
				detail.Truncated = true
			}
			inserted = true
		}
	}
	if hasChanges && !inserted {
		detail.Groups = append(detail.Groups, changes)
		if changes.Truncated {
			detail.Truncated = true
		}
	}
	return detail, nil
}

// SummaryView returns target-level Summary blocks shared by TUI and MCP.
func (t *Target) SummaryView(ctx context.Context) (SummaryView, error) {
	max := t.maxViewRows()
	headers, err := t.db.ListAllResearcherHeaders(ctx)
	if err != nil {
		return SummaryView{}, err
	}
	scope, err := t.db.ListAllScope(ctx)
	if err != nil {
		return SummaryView{}, err
	}
	findings, err := t.db.ListMailFindings(ctx, max+1)
	if err != nil {
		return SummaryView{}, err
	}
	records, err := t.db.ListMailRecords(ctx, "", max+1)
	if err != nil {
		return SummaryView{}, err
	}
	matcher, err := t.scopeMatcher(ctx)
	if err != nil {
		return SummaryView{}, err
	}
	cats, err := t.db.ListCats(ctx, "", max+1)
	if err != nil {
		return SummaryView{}, err
	}
	cats = filterScopedCats(cats, matcher)
	truncated := false
	if len(findings) > max {
		truncated = true
		findings = findings[:max]
	}
	if len(records) > max {
		truncated = true
		records = records[:max]
	}
	if len(cats) > max {
		truncated = true
		cats = cats[:max]
	}
	out := SummaryView{
		Domain: t.domain, Apex: t.domain,
		ResearcherHeaders: headers, Scope: scope,
		ScopeImplicitDefault: len(scope) == 0,
		MailFindings:         findings, MailRecords: records, Cats: cats,
		Truncated: truncated,
	}
	hostRows, _, hostErr := t.inScopeHostRows(ctx, "")
	if hostErr != nil {
		return SummaryView{}, hostErr
	}
	out.Counts.Hosts = len(hostRows)
	hostnames := make([]string, 0, len(hostRows))
	for _, row := range hostRows {
		hostnames = append(hostnames, row.Domain)
	}
	ipRows, _, ipErr := t.inScopeIPRows(ctx, "")
	if ipErr != nil {
		return SummaryView{}, ipErr
	}
	out.Counts.IPs = len(ipRows)
	ips := make([]string, 0, len(ipRows))
	for _, row := range ipRows {
		ips = append(ips, row.IP)
	}
	counts, countErr := t.db.CountEvidenceInScope(ctx, hostnames, ips)
	if countErr != nil {
		return SummaryView{}, countErr
	}
	out.Counts.URLs = counts.URLs
	out.Counts.Endpoints = counts.Endpoints
	out.Counts.Secrets = counts.Secrets
	out.Counts.Specs = counts.Specs
	out.Counts.CVEs = counts.CVEs
	run, err := t.latestRun(ctx)
	if err != nil {
		return SummaryView{}, err
	}
	if run != nil {
		out.Run = &RunView{
			ID: run.ID, State: run.State, Stage: run.Stage,
			StartedAt: run.StartedAt, FinishedAt: run.FinishedAt.String,
		}
		deltaCounts, deltaErr := t.db.DeltaKindCountsScoped(ctx, run.ID, hostnames, ips)
		if deltaErr != nil {
			return SummaryView{}, deltaErr
		}
		out.DeltaCounts = deltaCounts
		catches, catchErr := t.db.ListCatchAll(ctx, run.ID, "", max+1)
		if catchErr != nil {
			return SummaryView{}, catchErr
		}
		catches = filterScopedCatchAll(catches, matcher)
		if len(catches) > max {
			out.Truncated = true
			catches = catches[:max]
		}
		out.CatchAll = catches
	}
	return out, nil
}

func filterScopedCats(cats []store.CatRow, matcher scope.Matcher) []store.CatRow {
	out := cats[:0]
	for _, cat := range cats {
		if cat.Hostname != "" && matcher.MatchesHost(cat.Hostname) {
			out = append(out, cat)
		}
	}
	return out
}

func filterScopedCatchAll(rows []store.CatchAll, matcher scope.Matcher) []store.CatchAll {
	out := rows[:0]
	for _, row := range rows {
		if matcher.CoversZone(row.Zone) {
			out = append(out, row)
		}
	}
	return out
}
