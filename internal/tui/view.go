package tui

import (
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
)

// View renders the whole terminal frame and installs mouse hit testing.
func (m *App) View() tea.View {
	render := *m
	render.alerts = nil
	content, hits := render.renderFrame()
	view := tea.NewView(content)
	if m.theme.plain {
		view.AltScreen = false
		view.MouseMode = tea.MouseModeNone
		view.OnMouse = nil
		view.WindowTitle = ""
	} else {
		view.AltScreen = true
		view.MouseMode = tea.MouseModeCellMotion
		view.WindowTitle = "sever"
		view.OnMouse = func(msg tea.MouseMsg) tea.Cmd {
			click, ok := msg.(tea.MouseClickMsg)
			if !ok || click.Button != tea.MouseLeft {
				return nil
			}
			mouse := click.Mouse()
			hit, ok := hitTest(hits, mouse.X, mouse.Y)
			if !ok {
				return nil
			}
			switch hit.Action {
			case hitLink:
				url := hit.URL
				return func() tea.Msg { return linkClickedMsg{url: url} }
			default:
				return nil
			}
		}
	}
	return view
}

func (m *App) renderFrame() (string, []hitRegion) {
	if m.width <= 0 || m.height <= 0 {
		return m.theme.render(m.theme.Text, "loading..."), nil
	}
	layout := m.layout()
	if layout.TooSmall {
		return m.theme.bold(m.theme.Warning, "terminal too small (minimum 90x15)"), nil
	}
	m.alerts = nil
	lines := make([]string, m.height)
	headerLine, headerHits := m.renderHeader(layout.Header.W)
	lines[layout.Header.Y] = headerLine
	lines[layout.Divider.Y] = m.theme.render(m.theme.Muted, strings.Repeat("·", layout.Divider.W))
	if m.screen == screenDetail {
		lines[layout.Detail.Y] = m.detailHeaderLine(layout.Detail.W)
		lines[layout.DetailDivider.Y] = m.theme.render(m.theme.Muted, strings.Repeat("·", layout.DetailDivider.W))
		lines[layout.Tabs.Y] = m.renderTabs(layout.Tabs.W)
		lines[layout.TabDivider.Y] = m.theme.render(m.theme.Muted, strings.Repeat("·", layout.TabDivider.W))
	}
	hits := append([]hitRegion{}, headerHits...)
	var bodyLines []string
	switch m.overlay {
	case overlayHelp:
		bodyLines = m.renderHelpBody(layout.Body.H, layout.Body.W)
	case overlayFilterPanel:
		bodyLines = m.renderFilterPanelBody(layout.Body.W, layout.Body.H)
	default:
		if m.screen == screenTargets {
			bodyLines = m.renderTargetsBody(layout)
			if m.targets.filterEditing {
				bodyLines = renderSearchOverlay(m.theme, bodyLines, layout.Body.W, layout.Body.H,
					"Search targets", m.targets.filterInput)
			}
		} else {
			var bodyHits []hitRegion
			bodyLines, bodyHits = m.renderDetailBody(layout)
			switch {
			case m.detail.section == "hosts" && m.detail.hosts.searchEditing:
				bodyLines = renderSearchOverlay(m.theme, bodyLines, layout.Body.W, layout.Body.H,
					"Search hosts", m.detail.hosts.searchInput)
				bodyHits = nil
			case m.detail.section == "ips" && m.detail.ips.searchEditing:
				bodyLines = renderSearchOverlay(m.theme, bodyLines, layout.Body.W, layout.Body.H,
					"Search ips", m.detail.ips.searchInput)
				bodyHits = nil
			}
			hits = append(hits, bodyHits...)
		}
	}
	for i := 0; i < len(bodyLines) && i < layout.Body.H; i++ {
		lines[layout.Body.Y+i] = bodyLines[i]
	}
	if m.screen == screenDetail && m.overlay == overlayNone {
		modal := false
		var modalHits []hitRegion
		switch {
		case m.detail.section == "hosts" && m.detail.hosts.detailOpen:
			modalHits = m.overlayHostDetailCard(lines, m.width, m.height)
			modal = true
		case m.detail.section == "ips" && m.detail.ips.detailOpen:
			modalHits = m.overlayIPDetailCard(lines, m.width, m.height)
			modal = true
		}
		if m.detail.recordOpen {
			modalHits = m.overlayRecordCard(lines, m.width, m.height)
			modal = true
		}
		if modal {
			hits = modalHits
		}
	}
	divider := m.theme.render(m.theme.Muted, strings.Repeat("·", layout.W))
	lines[layout.FooterDivider.Y] = divider
	lines[layout.Footer.Y] = m.renderFooter(layout.Footer.W)
	lines[layout.AlertDivider.Y] = divider
	lines[layout.Alert.Y] = m.renderAlertRow(layout.Alert.W)
	return strings.Join(lines, "\n"), hits
}

func (m *App) lastUpdated() time.Time {
	if m.screen == screenTargets {
		return m.targets.load.at
	}
	latest := m.detail.status.at
	for _, candidate := range []time.Time{
		m.detail.summaryView.at, m.detail.hosts.load.at,
		m.detail.ips.load.at, m.detail.logs.allLoad.at,
	} {
		if candidate.After(latest) {
			latest = candidate
		}
	}
	return latest
}

func (m *App) isStale() bool {
	if m.screen == screenTargets {
		return m.targets.load.stale
	}
	return m.detail.status.stale || m.detail.summaryView.stale ||
		m.detail.hosts.load.stale || m.detail.ips.load.stale ||
		m.detail.logs.allLoad.stale
}

func (m *App) renderHeader(width int) (string, []hitRegion) {
	theme := m.theme
	version := strings.TrimPrefix(m.version, "v")
	if version == "" {
		version = "0.0.0"
	}
	timestamp := formatDisplayTime(m.lastUpdated())
	versionText := "SEVER v" + version
	var line strings.Builder
	line.WriteString(theme.bold(theme.Accent, versionText))
	line.WriteString(theme.render(theme.Muted, "  |  "))
	line.WriteString(theme.render(theme.Muted, "DATA LAST UPDATED: "))
	timeColor := theme.Info
	if m.isStale() {
		timeColor = theme.Warning
	}
	line.WriteString(theme.bold(timeColor, timestamp))
	return truncateDisplay(line.String(), width), nil
}

func (m *App) renderTabs(width int) string {
	theme := m.theme
	parts := make([]string, 0, len(curatedTabs)+1)
	activeFound := false
	for _, tab := range curatedTabs {
		label := sectionLabel(tab)
		if tab == m.detail.section {
			activeFound = true
			parts = append(parts, theme.bold(theme.Accent, "["+label+"]"))
		} else {
			parts = append(parts, theme.render(theme.Muted, " "+label+" "))
		}
	}
	if !activeFound && m.detail.section != "" {
		parts = append(parts, theme.bold(theme.Accent, "["+sectionLabel(m.detail.section)+"]"))
	}
	// Narrow terminals drop trailing labels rather than ellipsizing the
	// active one; tab cycling still reaches every section.
	return truncateDisplay(strings.Join(parts, ""), width)
}

func (m *App) addWarning(text string) {
	m.addAlert(alertWarning, sanitizeText(text))
}

func (m *App) addError(text string) {
	m.addAlert(alertError, sanitizeText(text))
}

func (m *App) addAlert(level alertLevel, text string) {
	if strings.TrimSpace(text) == "" {
		return
	}
	for _, existing := range m.alerts {
		if existing.level == level && existing.text == text {
			return
		}
	}
	m.alerts = append(m.alerts, alert{level: level, text: text})
}

func (m *App) renderAlertRow(width int) string {
	var errors, warnings []string
	if m.toast != "" {
		errors = append(errors, sanitizeText(m.toast))
	}
	for _, item := range m.alerts {
		if item.level == alertError {
			errors = append(errors, item.text)
		} else {
			warnings = append(warnings, item.text)
		}
	}
	priorityWarnings := make([]string, 0, len(warnings))
	otherWarnings := make([]string, 0, len(warnings))
	for _, text := range warnings {
		if strings.HasPrefix(text, "columns hidden") {
			priorityWarnings = append(priorityWarnings, text)
		} else {
			otherWarnings = append(otherWarnings, text)
		}
	}
	warnings = append(priorityWarnings, otherWarnings...)
	seen := map[string]bool{}
	parts := make([]string, 0, len(errors)+len(warnings))
	for _, text := range errors {
		if seen[text] {
			continue
		}
		seen[text] = true
		parts = append(parts, "ERROR: "+text)
	}
	for _, text := range warnings {
		if seen[text] {
			continue
		}
		seen[text] = true
		parts = append(parts, "WARNING: "+text)
	}
	if len(parts) == 0 {
		return ""
	}
	return m.theme.bold(m.theme.Error, truncateDisplay(strings.Join(parts, "  |  "), width))
}

func (m *App) renderFooter(width int) string {
	theme := m.theme
	var plain string
	switch {
	case m.overlay == overlayHelp:
		plain = "j/k scroll  esc or ? closes help"
	case m.overlay == overlayFilterPanel:
		plain = "j/k field  h/l change  enter edit or apply  a apply  c reset  esc cancel"
	case m.screen == screenTargets:
		plain = "j/k move  enter open  / search  r refresh  ? help  q quit"
		if targetFilter := strings.TrimSpace(m.targets.filter); targetFilter != "" {
			plain = "x reset search  search: " + sanitizeText(targetFilter) + "  " + plain
		}
	case m.detail.section == "logs":
		plain = "/ search  f filter  tab section  j/k move  enter record  o open link  r refresh  ? help  q quit"
		if query := strings.TrimSpace(m.detail.logs.filter.Query); query != "" {
			plain = "x reset search  search: " + sanitizeText(query) + "  " + plain
		}
	case m.detail.section == "summary":
		plain = "j/k scroll  tab section  r refresh  ? help  q quit"
	case m.detail.section == "hosts":
		plain = "/ search  j/k move  enter open  tab section  r refresh  ? help  q quit"
		if m.detail.hosts.detailOpen {
			plain = "j/k scroll  [ ] group  n/p page  enter record  o open link  esc close  r refresh  ? help"
		}
		query := m.detail.hosts.search
		if query != "" {
			plain = "x reset search  search: " + sanitizeText(query) + "  " + plain
		}
	case m.detail.section == "ips":
		plain = "/ search  j/k move  enter open  tab section  r refresh  ? help  q quit"
		if m.detail.ips.detailOpen {
			plain = "j/k scroll  [ ] group  n/p page  enter record  o open link  esc close  r refresh  ? help"
		}
		query := m.detail.ips.search
		if query != "" {
			plain = "x reset search  search: " + sanitizeText(query) + "  " + plain
		}
	default:
		plain = "j/k move  enter record  o open link  tab section  r refresh  ? help  q quit"
	}
	return theme.render(theme.Muted, truncateDisplay(plain, width))
}

func (m *App) renderTargetsBody(layout frameLayout) []string {
	theme := m.theme
	state := &m.targets
	rows := state.visibleRows()
	if state.filter != "" {
		m.addWarning("showing filtered targets for: " + state.filter)
	}
	sub := make([]string, 0, 3)
	if state.load.status == loadError && state.load.stale {
		m.addWarning("stale: " + errorText(state.load.err))
	}
	if state.load.status == loadError && !state.load.stale {
		m.addError(errorText(state.load.err))
		return append(sub, theme.render(theme.Muted, "press r to retry"))
	}
	if state.load.status == loadLoading && !state.load.hasData {
		return append(sub, theme.render(theme.Muted, "loading targets..."))
	}
	if len(rows) == 0 {
		if state.filter != "" {
			return append(sub, theme.render(theme.Muted, "no targets match filter"))
		}
		return append(sub, theme.render(theme.Muted, "no stored targets; run discovery through MCP"))
	}
	tableRows := buildTargetRows(rows, m.spinner.View())
	columns, dropped := columnsForSection("targets", tableRows, layout.W)
	if dropped > 0 {
		m.addWarning("columns hidden: " + intText(dropped))
	}
	height := layout.H - len(sub)
	table := renderTable(theme, "targets", tableRows, columns,
		state.cursor, state.offset, layout.W, height, layout.Y+len(sub))
	return append(sub, table.lines...)
}

func (m *App) renderDetailBody(layout frameLayout) ([]string, []hitRegion) {
	if m.detail.status.stale {
		m.addWarning("stale target metadata")
	}
	lines := make([]string, 0, 4)
	switch m.detail.section {
	case "hosts":
		return m.renderHostsBody(layout, lines)
	case "ips":
		return m.renderIPsBody(layout, lines)
	case "summary":
		return m.renderSummaryViewBody(layout, lines)
	default:
		return m.renderLogsViewBody(layout, lines)
	}
}

func (m *App) detailHeaderLine(width int) string {
	theme := m.theme
	head := theme.bold(theme.Accent, sanitizeText(m.detail.domain))
	if m.detail.status.hasData {
		status := m.detail.status.data
		head += "  " + statusBadgeWithFrame(theme, sanitizeText(status.State), m.spinner.View())
		if status.RunID != 0 {
			head += "  " + theme.render(theme.Muted, "LAST RUN ") +
				theme.bold(theme.Info, int64Text(status.RunID))
		}
		if status.StartedAt != "" {
			head += "  " + theme.render(theme.Muted, "STARTED AT ") +
				theme.bold(theme.Info, formatTimestampString(status.StartedAt))
		}
		if status.Stage != "" {
			head += "  " + theme.render(theme.Muted, "STAGE ") +
				theme.bold(theme.Info, sanitizeText(status.Stage))
		}
		if status.Total > 0 {
			head += "  " + theme.bold(theme.Info,
				intText(status.Done)+"/"+intText(status.Total))
		}
	}
	return truncateDisplay(head, width)
}

func (m *App) helpLineCount() int {
	return 3 + len(m.keys.entries())
}

func (m *App) clampHelpOffset() {
	height := m.layout().H
	if height < 1 {
		m.helpOffset = 0
		return
	}
	maxOffset := m.helpLineCount() - height
	if maxOffset < 0 {
		maxOffset = 0
	}
	if m.helpOffset > maxOffset {
		m.helpOffset = maxOffset
	}
	if m.helpOffset < 0 {
		m.helpOffset = 0
	}
}

func (m *App) renderHelpBody(height, width int) []string {
	theme := m.theme
	lines := []string{theme.bold(theme.Accent, "Help")}
	legend := statusBadgeWithFrame(theme, "running", m.spinner.View()) + "  " +
		stateBadge(theme, "completed") + "  " +
		stateBadge(theme, "interrupted") + "  " +
		stateBadge(theme, "error") + "  " +
		stateBadge(theme, "no_runs")
	lines = append(lines, "  "+legend)
	lines = append(lines, "  mouse: click links; terminal-native link activation may need a modifier")
	for _, entry := range m.keys.entries() {
		plain := "  " + padRight(entry.key, 14) + entry.desc
		lines = append(lines, theme.render(theme.Text, truncateDisplay(plain, width)))
	}
	if height < 1 {
		return nil
	}
	maxOffset := len(lines) - height
	if maxOffset < 0 {
		maxOffset = 0
	}
	offset := m.helpOffset
	if offset > maxOffset {
		offset = maxOffset
	}
	if offset < 0 {
		offset = 0
	}
	end := offset + height
	if end > len(lines) {
		end = len(lines)
	}
	return lines[offset:end]
}

func errorText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
