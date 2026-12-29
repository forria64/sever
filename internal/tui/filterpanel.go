package tui

func (m *App) renderFilterPanelBody(width, height int) []string {
	theme := m.theme
	logs := &m.detail.logs
	if logs.panelError != "" {
		m.addError(logs.panelError)
	}
	visibleFields := height - 1
	if visibleFields < 1 {
		return []string{theme.bold(theme.Accent, "Log filter panel")}
	}
	start := 0
	if logs.panelField >= visibleFields {
		start = logs.panelField - visibleFields + 1
	}
	end := start + visibleFields
	if end > logPanelFieldCount {
		end = logPanelFieldCount
	}
	title := "Log filter panel"
	if start > 0 {
		title += "  ^ more"
	}
	if end < logPanelFieldCount {
		title += "  v more"
	}
	lines := []string{theme.bold(theme.Accent, truncateDisplay(title, width))}
	for field := start; field < end; field++ {
		marker := "  "
		if field == logs.panelField {
			marker = "> "
		}
		value := logPanelValue(logs, field)
		if logs.panelEditing && field == logs.panelField {
			value = logs.panelInput + "_"
		}
		if field == logPanelApply {
			value = "press enter or a"
		}
		plain := marker + padRight(logPanelFieldName(field), 16) + " : " + value
		plain = truncateDisplay(plain, width)
		if field == logs.panelField {
			lines = append(lines, theme.bold(theme.Accent, plain))
		} else {
			lines = append(lines, theme.render(theme.Text, plain))
		}
	}
	return lines
}
