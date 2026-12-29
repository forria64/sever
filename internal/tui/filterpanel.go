package tui

func (m *App) renderFilterPanelBody(width, height int) []string {
	theme := m.theme
	logs := &m.detail.logs
	lines := []string{theme.bold(theme.Accent, "Log filter panel")}
	if logs.panelError != "" {
		m.addError(logs.panelError)
	}
	for field := 0; field < logPanelFieldCount && len(lines) < height; field++ {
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
