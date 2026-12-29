package tui

import (
	"fmt"
	"strings"
	"time"

	"charm.land/bubbles/v2/key"
	"charm.land/bubbles/v2/spinner"
	tea "charm.land/bubbletea/v2"

	"github.com/forria64/sever/internal/jobs"
	"github.com/forria64/sever/internal/query"
)

// Update routes input, async replies, and spinner ticks through the model.
func (m *App) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	if _, ok := msg.(spinner.TickMsg); ok {
		if !m.needsSpinner() {
			m.spinning = false
			return m, nil
		}
		var cmd tea.Cmd
		m.spinner, cmd = m.spinner.Update(msg)
		m.spinning = true
		if cmd == nil && m.needsSpinner() {
			cmd = m.spinner.Tick
		}
		return m, cmd
	}
	model, cmd := m.update(msg)
	if m.needsSpinner() {
		if !m.spinning {
			m.spinning = true
			cmd = tea.Batch(cmd, m.spinner.Tick)
		}
	} else {
		m.spinning = false
	}
	return model, cmd
}

func (m *App) update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch typed := msg.(type) {
	case tea.BackgroundColorMsg:
		if m.themeMode == "auto" {
			plain := m.theme.plain
			m.theme = newThemeFromSpec(m.themeSpec, typed.IsDark())
			m.theme.plain = m.theme.plain || plain
		}
		return m, nil
	case tea.WindowSizeMsg:
		m.width = typed.Width
		m.height = typed.Height
		m.ensureVisible()
		return m, nil
	case tea.KeyPressMsg:
		return m, m.handleKey(typed)
	case targetsLoadedMsg:
		m.handleTargetsLoaded(typed)
		return m, nil
	case statusLoadedMsg:
		m.handleStatusLoaded(typed)
		return m, nil
	case runsLoadedMsg:
		m.handleRunsLoaded(typed)
		return m, nil
	case hostsLoadedMsg:
		m.handleHostsLoaded(typed)
		return m, nil
	case hostDetailLoadedMsg:
		m.handleHostDetailLoaded(typed)
		return m, nil
	case ipsLoadedMsg:
		m.handleIPsLoaded(typed)
		return m, nil
	case ipDetailLoadedMsg:
		m.handleIPDetailLoaded(typed)
		return m, nil
	case summaryViewLoadedMsg:
		m.handleSummaryViewLoaded(typed)
		return m, nil
	case allLogsLoadedMsg:
		m.handleAllLogsLoaded(typed)
		return m, nil
	case linkClickedMsg:
		if safe, ok := safeURL(typed.url); ok {
			return m, openLinkCmd(m.open, safe)
		}
		return m, nil
	case openErrorMsg:
		m.toast = fmt.Sprintf("open failed: %v (%s)", typed.err, typed.url)
		return m, nil
	}
	return m, nil
}

func (m *App) needsSpinner() bool {
	if m.screen == screenTargets {
		if m.targets.load.status == loadLoading {
			return true
		}
		if m.overlay == overlayNone {
			for _, row := range m.targets.visibleRows() {
				if row.State == "running" {
					return true
				}
			}
		}
		return false
	}
	if m.detail.status.status == loadLoading {
		return true
	}
	if m.overlay == overlayNone {
		if m.detail.status.hasData && m.detail.status.data.State == "running" {
			return true
		}
	}
	switch m.detail.section {
	case "hosts":
		return m.detail.hosts.load.status == loadLoading || m.detail.hosts.detailLoad.status == loadLoading
	case "ips":
		return m.detail.ips.load.status == loadLoading || m.detail.ips.detailLoad.status == loadLoading
	case "summary":
		return m.detail.summaryView.status == loadLoading
	case "logs":
		return m.detail.logs.allLoad.status == loadLoading || m.detail.logs.paging
	default:
		return false
	}
}

func (m *App) handleKey(msg tea.KeyPressMsg) tea.Cmd {
	if msg.String() == "ctrl+c" {
		return m.quit()
	}
	if m.toast != "" {
		m.toast = ""
	}
	if m.overlay == overlayHelp {
		switch {
		case msg.String() == "esc" || msg.String() == "?" || msg.String() == "enter" ||
			key.Matches(msg, m.keys.Quit):
			m.overlay = overlayNone
		case key.Matches(msg, m.keys.Up):
			m.helpOffset--
		case key.Matches(msg, m.keys.Down):
			m.helpOffset++
		case key.Matches(msg, m.keys.PageUp):
			m.helpOffset -= m.visibleTableRows()
		case key.Matches(msg, m.keys.PageDown):
			m.helpOffset += m.visibleTableRows()
		case key.Matches(msg, m.keys.Home):
			m.helpOffset = 0
		}
		m.clampHelpOffset()
		return nil
	}
	if m.overlay == overlayFilterPanel {
		return m.handleFilterPanelKey(msg)
	}
	if m.screen == screenTargets && m.targets.filterEditing {
		return m.handleTargetsFilterInput(msg)
	}
	if m.screen == screenDetail {
		if m.detail.section == "logs" && m.detail.logs.searchEditing {
			return m.handleLogsSearchInput(msg)
		}
		if m.detail.section == "hosts" && m.detail.hosts.searchEditing {
			return m.handleHostsSearchInput(msg)
		}
		if m.detail.section == "ips" && m.detail.ips.searchEditing {
			return m.handleIPsSearchInput(msg)
		}
		if m.detail.recordOpen {
			return m.handleRecordKey(msg)
		}
		if m.detail.section == "hosts" && m.detail.hosts.detailOpen {
			if key.Matches(msg, m.keys.Back) {
				m.detail.hosts.detailOpen = false
				return nil
			}
			if key.Matches(msg, m.keys.PrevGroup) {
				return m.stepHostDetailGroup(-1)
			}
			if key.Matches(msg, m.keys.NextGroup) {
				return m.stepHostDetailGroup(1)
			}
			if key.Matches(msg, m.keys.PrevPage) {
				return m.pageHostDetail(-1)
			}
			if key.Matches(msg, m.keys.NextPage) {
				return m.pageHostDetail(1)
			}
			return m.handleDetailPageKey(msg, m.detail.hosts.detailLoad.data.Groups,
				detailCardMessage(m.detail.hosts.detailLoad.err, m.detail.hosts.detailLoad.status,
					m.detail.hosts.detailLoad.stale, m.detail.hosts.detailLoad.hasData,
					"loading host detail..."),
				&m.detail.hosts.detailCursor, &m.detail.hosts.detailOffset, &m.detail.hosts.detailCache)
		}
		if m.detail.section == "ips" && m.detail.ips.detailOpen {
			if key.Matches(msg, m.keys.Back) {
				m.detail.ips.detailOpen = false
				return nil
			}
			if key.Matches(msg, m.keys.PrevGroup) {
				return m.stepIPDetailGroup(-1)
			}
			if key.Matches(msg, m.keys.NextGroup) {
				return m.stepIPDetailGroup(1)
			}
			if key.Matches(msg, m.keys.PrevPage) {
				return m.pageIPDetail(-1)
			}
			if key.Matches(msg, m.keys.NextPage) {
				return m.pageIPDetail(1)
			}
			return m.handleDetailPageKey(msg, m.detail.ips.detailLoad.data.Groups,
				detailCardMessage(m.detail.ips.detailLoad.err, m.detail.ips.detailLoad.status,
					m.detail.ips.detailLoad.stale, m.detail.ips.detailLoad.hasData,
					"loading ip detail..."),
				&m.detail.ips.detailCursor, &m.detail.ips.detailOffset, &m.detail.ips.detailCache)
		}
	}
	if key.Matches(msg, m.keys.Quit) {
		return m.quit()
	}
	if key.Matches(msg, m.keys.Help) {
		m.overlay = overlayHelp
		m.helpOffset = 0
		return nil
	}
	if m.screen == screenTargets {
		return m.handleTargetsKey(msg)
	}
	return m.handleDetailKey(msg)
}

func (m *App) handleTargetsKey(msg tea.KeyPressMsg) tea.Cmd {
	if key.Matches(msg, m.keys.Clear) && m.targets.filter != "" {
		m.targets.filter = ""
		m.targets.filterInput = ""
		m.targets.filterEditing = false
		m.targets.cursor = 0
		m.targets.offset = 0
		return nil
	}
	rows := m.targets.visibleRows()
	count := len(rows)
	moveCursor(&m.targets.cursor, count, msg, m.keys, m.visibleTableRows())
	switch {
	case key.Matches(msg, m.keys.Enter):
		if count > 0 {
			row := rows[clampCursor(m.targets.cursor, count)]
			return m.openDetail(row.Domain)
		}
	case key.Matches(msg, m.keys.Filter):
		m.targets.filterEditing = true
		m.targets.filterInput = m.targets.filter
	case key.Matches(msg, m.keys.Refresh):
		return m.refreshCurrentView()
	}
	m.targets.cursor = clampCursor(m.targets.cursor, count)
	m.targets.offset = clampOffset(m.targets.cursor, m.targets.offset, m.visibleTableRows())
	return nil
}

func moveCursor(cursor *int, count int, msg tea.KeyPressMsg, keys keyMap, visible int) {
	if count <= 0 {
		*cursor = 0
		return
	}
	switch {
	case key.Matches(msg, keys.Up):
		*cursor--
	case key.Matches(msg, keys.Down):
		*cursor++
	case key.Matches(msg, keys.PageUp):
		*cursor -= visible
	case key.Matches(msg, keys.PageDown):
		*cursor += visible
	case key.Matches(msg, keys.Home):
		*cursor = 0
	case key.Matches(msg, keys.End):
		*cursor = count - 1
	}
	*cursor = clampCursor(*cursor, count)
}

func (m *App) handleDetailKey(msg tea.KeyPressMsg) tea.Cmd {
	if key.Matches(msg, m.keys.Back) {
		if m.closeDetailPage() {
			return nil
		}
		m.screen = screenTargets
		m.overlay = overlayNone
		return m.refreshTargets()
	}
	if key.Matches(msg, m.keys.NextTab) || key.Matches(msg, m.keys.PrevTab) {
		step := 1
		if key.Matches(msg, m.keys.PrevTab) {
			step = -1
		}
		index := m.detail.tabIndex + step
		if index < 0 {
			index = len(curatedTabs) - 1
		}
		if index >= len(curatedTabs) {
			index = 0
		}
		return m.selectSection(curatedTabs[index])
	}
	if key.Matches(msg, m.keys.Filter) {
		switch m.detail.section {
		case "logs":
			m.detail.logs.searchEditing = true
			m.detail.logs.searchInput = m.detail.logs.filter.Query
		case "hosts":
			if !m.detail.hosts.detailOpen {
				m.detail.hosts.searchEditing = true
				m.detail.hosts.searchInput = m.detail.hosts.search
			}
		case "ips":
			if !m.detail.ips.detailOpen {
				m.detail.ips.searchEditing = true
				m.detail.ips.searchInput = m.detail.ips.search
			}
		}
		return nil
	}
	if key.Matches(msg, m.keys.FilterPanel) && m.detail.section == "logs" {
		m.detail.logs.openPanel()
		m.detail.logs.runsGen = m.nextGen()
		m.overlay = overlayFilterPanel
		return loadRunsCmd(m.readContext(), m.svc, m.detail.domain, m.detail.logs.runsGen)
	}
	if key.Matches(msg, m.keys.Refresh) {
		return m.refreshCurrentView()
	}
	if m.detail.section == "hosts" {
		return m.handleHostsKey(msg)
	}
	if m.detail.section == "ips" {
		return m.handleIPsKey(msg)
	}
	if m.detail.section == "summary" {
		return m.handleSummaryKey(msg)
	}
	if m.detail.section == "logs" {
		return m.handleLogsViewKey(msg)
	}
	return nil
}

func (m *App) handleRecordKey(msg tea.KeyPressMsg) tea.Cmd {
	if key.Matches(msg, m.keys.Back) {
		m.detail.recordOpen = false
		return nil
	}
	if key.Matches(msg, m.keys.Quit) {
		return m.quit()
	}
	if key.Matches(msg, m.keys.Help) {
		m.overlay = overlayHelp
		m.helpOffset = 0
		return nil
	}
	fields, lines, _ := m.recordGeometry(m.width)
	count := len(fields)
	if key.Matches(msg, m.keys.OpenLink) || key.Matches(msg, m.keys.Enter) {
		if count > 0 && m.detail.recordCursor < count && fields[m.detail.recordCursor].URL != "" {
			return openLinkCmd(m.open, fields[m.detail.recordCursor].URL)
		}
		if url := primaryRowURL(m.detail.recordRow); url != "" {
			return openLinkCmd(m.open, url)
		}
		return nil
	}
	if key.Matches(msg, m.keys.Refresh) {
		return m.refreshCurrentView()
	}
	visible := m.cardVisibleRows()
	moveCursor(&m.detail.recordCursor, count, msg, m.keys, visible)
	m.scrollRecordCard(fields, lines, visible)
	return nil
}

func (m *App) handleTargetsFilterInput(msg tea.KeyPressMsg) tea.Cmd {
	return handleSearchInput(msg, &m.targets.filterEditing, &m.targets.filterInput,
		&m.targets.filter, func() tea.Cmd {
			m.targets.cursor = 0
			m.targets.offset = 0
			return nil
		})
}

func handleSearchInput(
	msg tea.KeyPressMsg, editing *bool, input, query *string, apply func() tea.Cmd,
) tea.Cmd {
	switch msg.String() {
	case "esc":
		*editing = false
		*input = *query
		return nil
	case "enter":
		*query = sanitizeText(strings.TrimSpace(*input))
		*editing = false
		return apply()
	case "backspace":
		*input = trimLastRune(*input)
		return nil
	default:
		if msg.Text != "" {
			*input += sanitizeText(msg.Text)
		}
		return nil
	}
}

func (m *App) handleFilterPanelKey(msg tea.KeyPressMsg) tea.Cmd {
	logs := &m.detail.logs
	if logs.panelEditing {
		switch msg.String() {
		case "esc":
			logs.panelEditing = false
			logs.panelInput = ""
		case "enter":
			setLogPanelText(logs, logs.panelField, sanitizeText(strings.TrimSpace(logs.panelInput)))
			logs.panelEditing = false
			logs.panelInput = ""
		case "backspace":
			logs.panelInput = trimLastRune(logs.panelInput)
		default:
			if msg.Text != "" {
				logs.panelInput += sanitizeText(msg.Text)
			}
		}
		return nil
	}
	switch {
	case key.Matches(msg, m.keys.Back):
		logs.cancelPanel()
		m.overlay = overlayNone
		return nil
	case key.Matches(msg, m.keys.Up):
		if logs.panelField > 0 {
			logs.panelField--
		}
		return nil
	case key.Matches(msg, m.keys.Down):
		if logs.panelField < logPanelFieldCount-1 {
			logs.panelField++
		}
		return nil
	case msg.String() == "h" || msg.String() == "left":
		cycleLogPanelField(logs, -1)
		return nil
	case msg.String() == "l" || msg.String() == "right":
		cycleLogPanelField(logs, 1)
		return nil
	case msg.String() == "enter":
		if logPanelIsText(logs.panelField) {
			logs.panelEditing = true
			logs.panelInput = logPanelText(logs, logs.panelField)
			return nil
		}
		if logs.panelField == logPanelApply {
			if logs.applyPanel() {
				m.overlay = overlayNone
				return m.reloadAllLogs(true)
			}
			return nil
		}
		cycleLogPanelField(logs, 1)
		return nil
	case msg.String() == "a":
		if logs.applyPanel() {
			m.overlay = overlayNone
			return m.reloadAllLogs(true)
		}
		return nil
	case msg.String() == "c":
		logs.clearFilters()
		return nil
	}
	return nil
}

func trimLastRune(value string) string {
	runes := []rune(value)
	if len(runes) == 0 {
		return ""
	}
	return string(runes[:len(runes)-1])
}

func beginLoad[T any](state *loadState[T], gen uint64) {
	state.gen = gen
	state.err = nil
	state.stale = false
	state.status = loadLoading
}

func applyLoaded[T any](state *loadState[T], gen uint64, data T, err error, at time.Time) {
	if state.gen != gen {
		return
	}
	if err != nil {
		state.stale = state.hasData
		state.status = loadError
		state.err = err
		return
	}
	state.data = data
	state.hasData = true
	state.status = loadLoaded
	state.err = nil
	state.stale = false
	state.at = at
}

func (m *App) openDetail(domain string) tea.Cmd {
	m.screen = screenDetail
	m.overlay = overlayNone
	m.detail = newDetailState(domain)
	m.detail.metaGen = m.nextGen()
	gen := m.detail.metaGen
	m.detail.status = loadState[jobs.Status]{status: loadLoading, gen: gen}
	m.detail.summaryGen = m.nextGen()
	m.detail.summaryView = loadState[query.SummaryView]{status: loadLoading, gen: m.detail.summaryGen}
	return tea.Batch(
		loadStatusCmd(m.readContext(), m.svc, domain, gen),
		loadSummaryViewCmd(m.readContext(), m.svc, domain, m.detail.summaryGen),
	)
}

func (m *App) selectSection(section string) tea.Cmd {
	m.detail.section = section
	m.detail.syncTab()
	m.detail.recordOpen = false
	m.detail.recordCursor = 0
	m.detail.recordOffset = 0
	m.overlay = overlayNone
	m.detail.hosts.detailOpen = false
	m.detail.ips.detailOpen = false
	metaCmd := m.reloadMeta()
	switch section {
	case "hosts":
		return tea.Batch(metaCmd, m.refreshHosts())
	case "ips":
		return tea.Batch(metaCmd, m.refreshIPs())
	case "summary":
		return tea.Batch(metaCmd, m.reloadSummaryView())
	case "logs":
		return tea.Batch(metaCmd, m.reloadAllLogs(true))
	}
	return metaCmd
}

func (m *App) refreshHosts() tea.Cmd {
	m.detail.hosts.gen = m.nextGen()
	beginLoad(&m.detail.hosts.load, m.detail.hosts.gen)
	return loadHostsCmd(m.readContext(), m.svc, m.detail.domain, m.detail.hosts.search, m.detail.hosts.gen)
}

func (m *App) refreshIPs() tea.Cmd {
	m.detail.ips.gen = m.nextGen()
	beginLoad(&m.detail.ips.load, m.detail.ips.gen)
	return loadIPsCmd(m.readContext(), m.svc, m.detail.domain, m.detail.ips.search, m.detail.ips.gen)
}

func (m *App) handleHostsSearchInput(msg tea.KeyPressMsg) tea.Cmd {
	h := &m.detail.hosts
	return handleSearchInput(msg, &h.searchEditing, &h.searchInput, &h.search, func() tea.Cmd {
		h.cursor = 0
		h.offset = 0
		return m.refreshHosts()
	})
}

func (m *App) handleIPsSearchInput(msg tea.KeyPressMsg) tea.Cmd {
	s := &m.detail.ips
	return handleSearchInput(msg, &s.searchEditing, &s.searchInput, &s.search, func() tea.Cmd {
		s.cursor = 0
		s.offset = 0
		return m.refreshIPs()
	})
}

func (m *App) reloadSummaryView() tea.Cmd {
	m.detail.summaryGen = m.nextGen()
	beginLoad(&m.detail.summaryView, m.detail.summaryGen)
	return loadSummaryViewCmd(m.readContext(), m.svc, m.detail.domain, m.detail.summaryGen)
}

func (m *App) reloadAllLogs(reset bool) tea.Cmd {
	logs := &m.detail.logs
	logs.allGen = m.nextGen()
	gen := logs.allGen
	if reset {
		logs.allCursor = 0
		logs.allOffset = 0
		logs.allHasMore = false
		logs.allNextCursor = 0
		logs.paging = false
		if !logs.allLoad.hasData {
			logs.allRows = nil
			logs.allLoad = loadState[query.LogsView]{status: loadLoading, gen: gen}
		} else {
			beginLoad(&logs.allLoad, gen)
		}
	} else {
		beginLoad(&logs.allLoad, gen)
	}
	logs.filter.LatestOnly = !logs.filter.AllRuns && logs.filter.Run == 0
	filter := logs.filter
	filter.Cursor = 0
	filter.Limit = 0
	return loadAllLogsCmd(m.readContext(), m.svc, m.detail.domain, filter, gen, false)
}

func (m *App) refreshTargets() tea.Cmd {
	if m.targets.load.status == loadLoading {
		return nil
	}
	m.targets.gen = m.nextGen()
	beginLoad(&m.targets.load, m.targets.gen)
	return loadTargetsCmd(m.readContext(), m.svc, m.targets.gen)
}

func (m *App) detailRefreshBlocked() bool {
	if m.detail.status.status == loadLoading {
		return true
	}
	switch m.detail.section {
	case "hosts":
		return m.detail.hosts.load.status == loadLoading || m.detail.hosts.detailLoad.status == loadLoading
	case "ips":
		return m.detail.ips.load.status == loadLoading || m.detail.ips.detailLoad.status == loadLoading
	case "summary":
		return m.detail.summaryView.status == loadLoading
	case "logs":
		return m.detail.logs.allLoad.status == loadLoading || m.detail.logs.paging
	default:
		return false
	}
}

func (m *App) refreshCurrentView() tea.Cmd {
	if m.screen == screenTargets {
		return m.refreshTargets()
	}
	if m.detailRefreshBlocked() {
		return nil
	}
	return m.reloadDetail()
}

func (m *App) reloadMeta() tea.Cmd {
	m.detail.metaGen = m.nextGen()
	gen := m.detail.metaGen
	beginLoad(&m.detail.status, gen)
	return loadStatusCmd(m.readContext(), m.svc, m.detail.domain, gen)
}

func (m *App) reloadDetail() tea.Cmd {
	cmds := []tea.Cmd{m.reloadMeta()}
	switch m.detail.section {
	case "hosts":
		if m.detail.hosts.detailOpen {
			cmds = append(cmds, m.loadHostDetail(
				m.detail.hosts.selectedHost, m.detail.hosts.detailGroup, m.detail.hosts.detailPage))
		} else {
			cmds = append(cmds, m.refreshHosts())
		}
	case "ips":
		if m.detail.ips.detailOpen {
			cmds = append(cmds, m.loadIPDetail(
				m.detail.ips.selectedIP, m.detail.ips.detailGroup, m.detail.ips.detailPage))
		} else {
			cmds = append(cmds, m.refreshIPs())
		}
	case "summary":
		cmds = append(cmds, m.reloadSummaryView())
	case "logs":
		cmds = append(cmds, m.reloadAllLogs(true))
	}
	return tea.Batch(cmds...)
}

func (m *App) handleTargetsLoaded(msg targetsLoadedMsg) {
	if msg.gen != m.targets.gen {
		return
	}
	applyLoaded(&m.targets.load, msg.gen, msg.rows, msg.err, msg.at)
	m.targets.cursor = clampCursor(m.targets.cursor, len(m.targets.visibleRows()))
	m.targets.offset = clampOffset(m.targets.cursor, m.targets.offset, m.visibleTableRows())
}

func (m *App) handleStatusLoaded(msg statusLoadedMsg) {
	if m.screen != screenDetail || msg.domain != m.detail.domain || msg.gen != m.detail.metaGen {
		return
	}
	applyLoaded(&m.detail.status, msg.gen, msg.status, msg.err, msg.at)
}

func (m *App) handleRunsLoaded(msg runsLoadedMsg) {
	if m.screen != screenDetail || msg.domain != m.detail.domain ||
		msg.gen != m.detail.logs.runsGen {
		return
	}
	if msg.err != nil {
		m.toast = "loading runs failed: " + errorText(msg.err)
		return
	}
	m.detail.logs.runs = msg.runs
}

func (m *App) ensureVisible() {
	m.targets.cursor = clampCursor(m.targets.cursor, len(m.targets.visibleRows()))
	m.targets.offset = clampOffset(m.targets.cursor, m.targets.offset, m.visibleTableRows())
	if m.screen != screenDetail {
		return
	}
	if m.detail.recordOpen {
		fields, lines, _ := m.recordGeometry(m.width)
		m.scrollRecordCard(fields, lines, m.cardVisibleRows())
		return
	}
	if m.detail.section == "logs" {
		m.detail.logs.allCursor = clampCursor(m.detail.logs.allCursor, len(m.detail.logs.allRows))
		m.detail.logs.allOffset = clampOffset(
			m.detail.logs.allCursor, m.detail.logs.allOffset, m.visibleTableRows(),
		)
		return
	}
	m.clampSummaryScroll()
}
