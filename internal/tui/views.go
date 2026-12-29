package tui

import (
	"context"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/forria64/sever/internal/query"
)

// HostsState holds the Hosts table and host detail selection.
type HostsState struct {
	gen             uint64
	load            loadState[query.HostList]
	search          string
	searchEditing   bool
	searchInput     string
	cursor          int
	offset          int
	detailGen       uint64
	detailOpen      bool
	detailLoad      loadState[query.HostDetail]
	detailCache     detailCardCache
	detailCursor    int
	detailOffset    int
	detailGroup     string
	detailPage      int
	detailPageSize  int
	detailGroupKeys []string
	selectedHost    string
}

// IPsState holds the IPs table and IP detail selection.
type IPsState struct {
	gen             uint64
	load            loadState[query.IPList]
	search          string
	searchEditing   bool
	searchInput     string
	cursor          int
	offset          int
	detailGen       uint64
	detailOpen      bool
	detailLoad      loadState[query.IPDetail]
	detailCache     detailCardCache
	detailCursor    int
	detailOffset    int
	detailGroup     string
	detailPage      int
	detailPageSize  int
	detailGroupKeys []string
	selectedIP      string
}

type hostsLoadedMsg struct {
	domain string
	gen    uint64
	list   query.HostList
	err    error
	at     time.Time
}

type hostDetailLoadedMsg struct {
	domain string
	host   string
	gen    uint64
	detail query.HostDetail
	err    error
	at     time.Time
}

type ipsLoadedMsg struct {
	domain string
	gen    uint64
	list   query.IPList
	err    error
	at     time.Time
}

type ipDetailLoadedMsg struct {
	domain string
	ip     string
	gen    uint64
	detail query.IPDetail
	err    error
	at     time.Time
}

type summaryViewLoadedMsg struct {
	domain string
	gen    uint64
	view   query.SummaryView
	err    error
	at     time.Time
}

type allLogsLoadedMsg struct {
	domain     string
	gen        uint64
	appendPage bool
	view       query.LogsView
	err        error
	at         time.Time
}

func loadHostsCmd(ctx context.Context, svc Service, domain, search string, gen uint64) tea.Cmd {
	return runRead(ctx,
		func(ctx context.Context) (query.HostList, error) {
			return svc.Hosts(ctx, domain, search, 0)
		},
		func(list query.HostList, err error) tea.Msg {
			return hostsLoadedMsg{domain: domain, gen: gen, list: list, err: err, at: time.Now()}
		},
	)
}

func loadHostDetailCmd(
	ctx context.Context, svc Service, domain, host, group string, cursor int, gen uint64,
) tea.Cmd {
	return runRead(ctx,
		func(ctx context.Context) (query.HostDetail, error) {
			return svc.HostDetail(ctx, domain, host, query.DetailOptions{Group: group, Cursor: cursor})
		},
		func(detail query.HostDetail, err error) tea.Msg {
			return hostDetailLoadedMsg{domain: domain, host: host, gen: gen, detail: detail, err: err, at: time.Now()}
		},
	)
}

func loadIPsCmd(ctx context.Context, svc Service, domain, search string, gen uint64) tea.Cmd {
	return runRead(ctx,
		func(ctx context.Context) (query.IPList, error) {
			return svc.IPs(ctx, domain, search, 0)
		},
		func(list query.IPList, err error) tea.Msg {
			return ipsLoadedMsg{domain: domain, gen: gen, list: list, err: err, at: time.Now()}
		},
	)
}

func loadIPDetailCmd(
	ctx context.Context, svc Service, domain, ip, group string, cursor int, gen uint64,
) tea.Cmd {
	return runRead(ctx,
		func(ctx context.Context) (query.IPDetail, error) {
			return svc.IPDetail(ctx, domain, ip, query.DetailOptions{Group: group, Cursor: cursor})
		},
		func(detail query.IPDetail, err error) tea.Msg {
			return ipDetailLoadedMsg{domain: domain, ip: ip, gen: gen, detail: detail, err: err, at: time.Now()}
		},
	)
}

func loadSummaryViewCmd(ctx context.Context, svc Service, domain string, gen uint64) tea.Cmd {
	return runRead(ctx,
		func(ctx context.Context) (query.SummaryView, error) {
			return svc.SummaryView(ctx, domain)
		},
		func(view query.SummaryView, err error) tea.Msg {
			return summaryViewLoadedMsg{domain: domain, gen: gen, view: view, err: err, at: time.Now()}
		},
	)
}

func loadAllLogsCmd(
	ctx context.Context, svc Service, domain string, filter query.LogQuery, gen uint64, appendPage bool,
) tea.Cmd {
	return runRead(ctx,
		func(ctx context.Context) (query.LogsView, error) {
			return svc.Logs(ctx, domain, filter)
		},
		func(view query.LogsView, err error) tea.Msg {
			return allLogsLoadedMsg{
				domain: domain, gen: gen, appendPage: appendPage,
				view: view, err: err, at: time.Now(),
			}
		},
	)
}

func loadRunsCmd(ctx context.Context, svc Service, domain string, gen uint64) tea.Cmd {
	return runRead(ctx,
		func(ctx context.Context) ([]query.Run, error) {
			return svc.Runs(ctx, domain)
		},
		func(runs []query.Run, err error) tea.Msg {
			return runsLoadedMsg{domain: domain, gen: gen, runs: runs, err: err}
		},
	)
}

type detailRowRef struct {
	group int
	row   int
	view  query.RowView
}

type detailCardCache struct {
	valid   bool
	dark    bool
	width   int
	cursor  int
	message string
	lines   []detailCardLine
}

func (c *detailCardCache) get(
	theme Theme, groups []query.GroupView, message string, width, cursor int,
) []detailCardLine {
	if c.valid && c.dark == theme.Dark && c.width == width && c.cursor == cursor && c.message == message {
		return c.lines
	}
	c.lines = detailCardLines(theme, groups, message, width, cursor)
	c.valid = true
	c.dark = theme.Dark
	c.width = width
	c.cursor = cursor
	c.message = message
	return c.lines
}

func (c *detailCardCache) invalidate() {
	*c = detailCardCache{}
}

func detailRowRefs(groups []query.GroupView) []detailRowRef {
	refs := make([]detailRowRef, 0)
	for gi, group := range groups {
		for ri, row := range group.Rows {
			refs = append(refs, detailRowRef{group: gi, row: ri, view: row})
		}
	}
	return refs
}
