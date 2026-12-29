package tui

import (
	"encoding/json"

	"charm.land/bubbles/v2/key"
	tea "charm.land/bubbletea/v2"

	"github.com/forria64/sever/internal/query"
)

func (m *App) handleHostsLoaded(msg hostsLoadedMsg) {
	h := &m.detail.hosts
	if m.screen != screenDetail || msg.domain != m.detail.domain || msg.gen != h.gen {
		return
	}
	applyLoaded(&h.load, msg.gen, msg.list, msg.err, msg.at)
	h.cursor = clampCursor(h.cursor, len(h.load.data.Rows))
	h.offset = clampOffset(h.cursor, h.offset, m.visibleTableRows())
}

func (m *App) handleHostDetailLoaded(msg hostDetailLoadedMsg) {
	h := &m.detail.hosts
	if m.screen != screenDetail || msg.domain != m.detail.domain ||
		msg.gen != h.detailGen || msg.host != h.selectedHost {
		return
	}
	applyLoaded(&h.detailLoad, msg.gen, msg.detail, msg.err, msg.at)
	if h.detailGroup == "" && msg.err == nil {
		h.detailGroupKeys = detailGroupKeys(msg.detail.Groups)
	}
	if msg.err == nil && h.detailPage == 0 && h.detailGroup != "" {
		h.detailPageSize = detailGroupRowCount(msg.detail.Groups, h.detailGroup)
	}
	h.detailCache.invalidate()
	count := detailRowCount(h.detailLoad.data.Groups)
	h.detailCursor = clampCursor(h.detailCursor, count)
	h.detailOffset = 0
}

func (m *App) handleIPsLoaded(msg ipsLoadedMsg) {
	s := &m.detail.ips
	if m.screen != screenDetail || msg.domain != m.detail.domain || msg.gen != s.gen {
		return
	}
	applyLoaded(&s.load, msg.gen, msg.list, msg.err, msg.at)
	s.cursor = clampCursor(s.cursor, len(s.load.data.Rows))
	s.offset = clampOffset(s.cursor, s.offset, m.visibleTableRows())
}

func (m *App) handleIPDetailLoaded(msg ipDetailLoadedMsg) {
	s := &m.detail.ips
	if m.screen != screenDetail || msg.domain != m.detail.domain ||
		msg.gen != s.detailGen || msg.ip != s.selectedIP {
		return
	}
	applyLoaded(&s.detailLoad, msg.gen, msg.detail, msg.err, msg.at)
	if s.detailGroup == "" && msg.err == nil {
		s.detailGroupKeys = detailGroupKeys(msg.detail.Groups)
	}
	if msg.err == nil && s.detailPage == 0 && s.detailGroup != "" {
		s.detailPageSize = detailGroupRowCount(msg.detail.Groups, s.detailGroup)
	}
	s.detailCache.invalidate()
	count := detailRowCount(s.detailLoad.data.Groups)
	s.detailCursor = clampCursor(s.detailCursor, count)
	s.detailOffset = 0
}

func (m *App) handleSummaryViewLoaded(msg summaryViewLoadedMsg) {
	if m.screen != screenDetail || msg.domain != m.detail.domain || msg.gen != m.detail.summaryGen {
		return
	}
	applyLoaded(&m.detail.summaryView, msg.gen, msg.view, msg.err, msg.at)
	if m.detail.summaryView.hasData {
		m.detail.summaryY = 0
	}
	m.clampSummaryScroll()
}

func (m *App) clampSummaryScroll() {
	if m.screen != screenDetail || m.detail.section != "summary" || !m.detail.summaryView.hasData {
		return
	}
	layout := m.layout()
	body := m.summaryViewLines(m.detail.summaryView.data, layout.W)
	maxY := len(body) - layout.H
	if maxY < 0 {
		maxY = 0
	}
	if m.detail.summaryY > maxY {
		m.detail.summaryY = maxY
	}
	if m.detail.summaryY < 0 {
		m.detail.summaryY = 0
	}
}

func (m *App) handleAllLogsLoaded(msg allLogsLoadedMsg) {
	logs := &m.detail.logs
	if m.screen != screenDetail || msg.domain != m.detail.domain || msg.gen != logs.allGen {
		return
	}
	logs.paging = false
	if msg.err != nil {
		logs.allLoad.err = msg.err
		logs.allLoad.status = loadError
		if logs.allLoad.hasData {
			logs.allLoad.stale = true
		}
		return
	}
	if msg.appendPage {
		logs.allRows = append(logs.allRows, msg.view.Events...)
	} else {
		logs.allRows = msg.view.Events
		logs.allCursor = 0
		logs.allOffset = 0
	}
	logs.allLoad.data = msg.view
	logs.allLoad.hasData = true
	logs.allLoad.status = loadLoaded
	logs.allLoad.stale = false
	logs.allLoad.err = nil
	logs.allLoad.at = msg.at
	logs.allHasMore = msg.view.NextCursor != nil
	if msg.view.NextCursor != nil {
		logs.allNextCursor = *msg.view.NextCursor
	} else {
		logs.allNextCursor = 0
	}
}

func (m *App) handleHostsKey(msg tea.KeyPressMsg) tea.Cmd {
	h := &m.detail.hosts
	if key.Matches(msg, m.keys.Clear) && h.search != "" {
		h.search = ""
		h.searchInput = ""
		h.searchEditing = false
		h.cursor = 0
		h.offset = 0
		return m.refreshHosts()
	}
	rows := h.load.data.Rows
	moveCursor(&h.cursor, len(rows), msg, m.keys, m.visibleTableRows())
	h.cursor = clampCursor(h.cursor, len(rows))
	h.offset = clampOffset(h.cursor, h.offset, m.visibleTableRows())
	if key.Matches(msg, m.keys.Enter) && len(rows) > 0 {
		return m.openHostDetail(rows[clampCursor(h.cursor, len(rows))].Domain)
	}
	return nil
}

func (m *App) openHostDetail(host string) tea.Cmd {
	h := &m.detail.hosts
	h.detailGroupKeys = nil
	return m.loadHostDetail(host, "", 0)
}

func (m *App) loadHostDetail(host, group string, cursor int) tea.Cmd {
	h := &m.detail.hosts
	if h.detailGroup != group || cursor == 0 {
		h.detailPageSize = 0
	}
	h.detailOpen = true
	h.selectedHost = host
	h.detailGroup = group
	h.detailPage = cursor
	h.detailGen = m.nextGen()
	h.detailLoad = loadState[query.HostDetail]{status: loadLoading, gen: h.detailGen}
	h.detailCursor = 0
	h.detailOffset = 0
	h.detailCache.invalidate()
	return loadHostDetailCmd(m.readContext(), m.svc, m.detail.domain, host, group, cursor, h.detailGen)
}

func (m *App) stepHostDetailGroup(step int) tea.Cmd {
	h := &m.detail.hosts
	options := append([]string{""}, h.detailGroupKeys...)
	index := 0
	for i, option := range options {
		if option == h.detailGroup {
			index = i
			break
		}
	}
	index = (index + step + len(options)) % len(options)
	return m.loadHostDetail(h.selectedHost, options[index], 0)
}

func (m *App) pageHostDetail(step int) tea.Cmd {
	h := &m.detail.hosts
	next, ok := nextDetailCursor(h.detailLoad.data.Groups, h.detailGroup, h.detailPage, step, h.detailPageSize)
	if !ok {
		return nil
	}
	return m.loadHostDetail(h.selectedHost, h.detailGroup, next)
}

func (m *App) handleIPsKey(msg tea.KeyPressMsg) tea.Cmd {
	s := &m.detail.ips
	if key.Matches(msg, m.keys.Clear) && s.search != "" {
		s.search = ""
		s.searchInput = ""
		s.searchEditing = false
		s.cursor = 0
		s.offset = 0
		return m.refreshIPs()
	}
	rows := s.load.data.Rows
	moveCursor(&s.cursor, len(rows), msg, m.keys, m.visibleTableRows())
	s.cursor = clampCursor(s.cursor, len(rows))
	s.offset = clampOffset(s.cursor, s.offset, m.visibleTableRows())
	if key.Matches(msg, m.keys.Enter) && len(rows) > 0 {
		return m.openIPDetail(rows[clampCursor(s.cursor, len(rows))].IP)
	}
	return nil
}

func (m *App) openIPDetail(ip string) tea.Cmd {
	s := &m.detail.ips
	s.detailGroupKeys = nil
	return m.loadIPDetail(ip, "", 0)
}

func (m *App) loadIPDetail(ip, group string, cursor int) tea.Cmd {
	s := &m.detail.ips
	if s.detailGroup != group || cursor == 0 {
		s.detailPageSize = 0
	}
	s.detailOpen = true
	s.selectedIP = ip
	s.detailGroup = group
	s.detailPage = cursor
	s.detailGen = m.nextGen()
	s.detailLoad = loadState[query.IPDetail]{status: loadLoading, gen: s.detailGen}
	s.detailCursor = 0
	s.detailOffset = 0
	s.detailCache.invalidate()
	return loadIPDetailCmd(m.readContext(), m.svc, m.detail.domain, ip, group, cursor, s.detailGen)
}

func (m *App) stepIPDetailGroup(step int) tea.Cmd {
	s := &m.detail.ips
	options := append([]string{""}, s.detailGroupKeys...)
	index := 0
	for i, option := range options {
		if option == s.detailGroup {
			index = i
			break
		}
	}
	index = (index + step + len(options)) % len(options)
	return m.loadIPDetail(s.selectedIP, options[index], 0)
}

func (m *App) pageIPDetail(step int) tea.Cmd {
	s := &m.detail.ips
	next, ok := nextDetailCursor(s.detailLoad.data.Groups, s.detailGroup, s.detailPage, step, s.detailPageSize)
	if !ok {
		return nil
	}
	return m.loadIPDetail(s.selectedIP, s.detailGroup, next)
}

func (m *App) closeDetailPage() bool {
	if m.detail.section == "hosts" && m.detail.hosts.detailOpen {
		m.detail.hosts.detailOpen = false
		return true
	}
	if m.detail.section == "ips" && m.detail.ips.detailOpen {
		m.detail.ips.detailOpen = false
		return true
	}
	return false
}

func (m *App) handleDetailPageKey(
	msg tea.KeyPressMsg, groups []query.GroupView, message string, cursor, offset *int, cache *detailCardCache,
) tea.Cmd {
	if key.Matches(msg, m.keys.Quit) {
		return m.quit()
	}
	if key.Matches(msg, m.keys.Help) {
		m.overlay = overlayHelp
		m.helpOffset = 0
		return nil
	}
	if key.Matches(msg, m.keys.Refresh) {
		return m.refreshCurrentView()
	}
	refs := detailRowRefs(groups)
	moveCursor(cursor, len(refs), msg, m.keys, m.visibleTableRows())
	m.scrollDetailCard(groups, message, cursor, offset, cache)
	if key.Matches(msg, m.keys.OpenLink) {
		if len(refs) > 0 {
			if url := refs[clampCursor(*cursor, len(refs))].view.URL; url != "" {
				return openLinkCmd(m.open, url)
			}
		}
		return nil
	}
	if key.Matches(msg, m.keys.Enter) && len(refs) > 0 {
		ref := refs[clampCursor(*cursor, len(refs))]
		m.detail.recordRow = tableRow(ref.view.Values)
		m.detail.recordOpen = true
		m.detail.recordCursor = 0
		m.detail.recordOffset = 0
	}
	return nil
}

// scrollDetailCard keeps the detail overlay window on the selected row;
// the offset is a line offset into the wrapped card body.
func (m *App) scrollDetailCard(groups []query.GroupView, message string, cursor, offset *int, cache *detailCardCache) {
	inner := cardWidth(m.width) - 4
	if inner < 1 {
		inner = 1
	}
	rowCount := detailRowCount(groups)
	*cursor = clampCursor(*cursor, rowCount)
	lines := cache.get(m.theme, groups, message, inner, *cursor)
	visible := m.cardVisibleRows()
	if visible < 1 {
		visible = 1
	}
	*offset = detailCardScroll(lines, *cursor, *offset, visible)
}

func (m *App) handleSummaryKey(msg tea.KeyPressMsg) tea.Cmd {
	visible := m.visibleTableRows()
	switch {
	case key.Matches(msg, m.keys.Up):
		m.detail.summaryY--
	case key.Matches(msg, m.keys.Down):
		m.detail.summaryY++
	case key.Matches(msg, m.keys.PageUp):
		m.detail.summaryY -= visible
	case key.Matches(msg, m.keys.PageDown):
		m.detail.summaryY += visible
	case key.Matches(msg, m.keys.Home):
		m.detail.summaryY = 0
	case key.Matches(msg, m.keys.End):
		m.detail.summaryY = len(m.summaryViewLines(m.detail.summaryView.data, m.layout().W))
	}
	if m.detail.summaryY < 0 {
		m.detail.summaryY = 0
	}
	m.clampSummaryScroll()
	return nil
}

func (m *App) handleLogsViewKey(msg tea.KeyPressMsg) tea.Cmd {
	logs := &m.detail.logs
	if key.Matches(msg, m.keys.Clear) && logs.filter.Query != "" {
		logs.filter.Query = ""
		logs.searchInput = ""
		logs.searchEditing = false
		logs.allCursor = 0
		logs.allOffset = 0
		return m.reloadAllLogs(true)
	}
	rows := logs.allRows
	visible := m.visibleTableRows()
	moveCursor(&logs.allCursor, len(rows), msg, m.keys, visible)
	logs.allCursor = clampCursor(logs.allCursor, len(rows))
	logs.allOffset = clampOffset(logs.allCursor, logs.allOffset, visible)
	if key.Matches(msg, m.keys.OpenLink) {
		if len(rows) > 0 {
			row := logEntryRow(rows[clampCursor(logs.allCursor, len(rows))])
			if url := primaryRowURL(row); url != "" {
				return openLinkCmd(m.open, url)
			}
		}
		return nil
	}
	if key.Matches(msg, m.keys.Enter) && len(rows) > 0 {
		row := logEntryRow(rows[clampCursor(logs.allCursor, len(rows))])
		m.detail.recordRow = row
		m.detail.recordOpen = true
		m.detail.recordCursor = 0
		m.detail.recordOffset = 0
		return nil
	}
	if key.Matches(msg, m.keys.Down) && logs.allCursor >= len(rows)-1 &&
		logs.allHasMore && !logs.paging && logs.allNextCursor != 0 {
		logs.paging = true
		filter := logs.filter
		filter.Cursor = logs.allNextCursor
		filter.Limit = 0
		return loadAllLogsCmd(m.readContext(), m.svc, m.detail.domain, filter, logs.allGen, true)
	}
	return nil
}

func (m *App) handleLogsSearchInput(msg tea.KeyPressMsg) tea.Cmd {
	logs := &m.detail.logs
	return handleSearchInput(msg, &logs.searchEditing, &logs.searchInput,
		&logs.filter.Query, func() tea.Cmd { return m.reloadAllLogs(true) })
}

func logEntryRow(event query.LogEvent) tableRow {
	refs, err := json.Marshal(event.Refs)
	if err != nil {
		refs = []byte("[]")
	}
	return tableRow{
		"Time":     formatTimestampString(event.TS),
		"Source":   sanitizeText(sourceBadgeText(event.Source)),
		"Phase":    sanitizeText(event.Phase),
		"Scope":    sanitizeText(event.Scope),
		"Target":   sanitizeText(event.Host),
		"Run":      int64Text(event.RunID),
		"Event":    sanitizeText(event.Event),
		"Observed": sanitizeText(event.Detail),
		"Refs":     sanitizeText(string(refs)),
	}
}
