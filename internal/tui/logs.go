package tui

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/forria64/sever/internal/query"
)

const (
	logPanelSource = iota
	logPanelAllRuns
	logPanelRun
	logPanelPhase
	logPanelScope
	logPanelTarget
	logPanelQuery
	logPanelSince
	logPanelUntil
	logPanelApply
	logPanelFieldCount
)

// LogsState holds rows, paging, and filter panel state for the log view.
type LogsState struct {
	filter    query.LogQuery
	sinceText string
	untilText string

	paging bool

	panelField   int
	panelEditing bool
	panelInput   string
	panelError   string
	savedFilter  query.LogQuery
	savedSince   string
	savedUntil   string

	runs    []query.Run
	runsGen uint64

	allGen        uint64
	allLoad       loadState[query.LogsView]
	allRows       []query.LogEvent
	allOffset     int
	allCursor     int
	allHasMore    bool
	allNextCursor int64
	searchEditing bool
	searchInput   string
}

func newLogsState() LogsState {
	return LogsState{
		filter: query.LogQuery{Source: query.LogSourceAll, AllRuns: true},
	}
}

func (l *LogsState) openPanel() {
	l.savedFilter = l.filter
	l.savedSince = l.sinceText
	l.savedUntil = l.untilText
	l.panelField = 0
	l.panelEditing = false
	l.panelInput = ""
	l.panelError = ""
}

func (l *LogsState) cancelPanel() {
	l.filter = l.savedFilter
	l.sinceText = l.savedSince
	l.untilText = l.savedUntil
	l.panelEditing = false
	l.panelInput = ""
	l.panelError = ""
}

func logPanelFieldName(field int) string {
	switch field {
	case logPanelSource:
		return "source"
	case logPanelAllRuns:
		return "all runs"
	case logPanelRun:
		return "run"
	case logPanelPhase:
		return "phase"
	case logPanelScope:
		return "scope"
	case logPanelTarget:
		return "target"
	case logPanelQuery:
		return "query text"
	case logPanelSince:
		return "since timestamp"
	case logPanelUntil:
		return "until timestamp"
	case logPanelApply:
		return "apply filters"
	default:
		return "field"
	}
}

func logPanelIsText(field int) bool {
	return field >= logPanelTarget && field <= logPanelUntil
}

func logPanelText(l *LogsState, field int) string {
	switch field {
	case logPanelTarget:
		return l.filter.Target
	case logPanelQuery:
		return l.filter.Query
	case logPanelSince:
		return l.sinceText
	case logPanelUntil:
		return l.untilText
	default:
		return ""
	}
}

func setLogPanelText(l *LogsState, field int, value string) {
	switch field {
	case logPanelTarget:
		l.filter.Target = value
	case logPanelQuery:
		l.filter.Query = value
	case logPanelSince:
		l.sinceText = value
	case logPanelUntil:
		l.untilText = value
	}
}

func logPanelValue(l *LogsState, field int) string {
	switch field {
	case logPanelSource:
		if l.filter.Source == "" {
			return query.LogSourceAll
		}
		return l.filter.Source
	case logPanelAllRuns:
		if l.filter.AllRuns {
			return "on"
		}
		return "off"
	case logPanelRun:
		if l.filter.Run == 0 {
			if l.filter.AllRuns {
				return "all runs"
			}
			return "latest"
		}
		return int64Text(l.filter.Run)
	case logPanelPhase:
		if l.filter.Phase == "" {
			return "any"
		}
		return l.filter.Phase
	case logPanelScope:
		if l.filter.Scope == "" {
			return "any"
		}
		return l.filter.Scope
	case logPanelTarget, logPanelQuery, logPanelSince, logPanelUntil:
		value := logPanelText(l, field)
		if value == "" {
			return "(empty)"
		}
		return value
	default:
		return ""
	}
}

func cycleLogPanelField(l *LogsState, direction int) {
	switch l.panelField {
	case logPanelSource:
		l.filter.Source = cycleOption(query.LogSources, l.filter.Source, direction, query.LogSourceAll)
	case logPanelAllRuns:
		l.filter.AllRuns = !l.filter.AllRuns
		if l.filter.AllRuns {
			l.filter.Run = 0
		}
	case logPanelRun:
		options := make([]string, 0, len(l.runs)+1)
		options = append(options, "0")
		for _, run := range l.runs {
			options = append(options, int64Text(run.ID))
		}
		current := int64Text(l.filter.Run)
		next := cycleOption(options, current, direction, "0")
		l.filter.Run = parseInt64(next)
		if l.filter.Run != 0 {
			l.filter.AllRuns = false
		}
	case logPanelPhase:
		l.filter.Phase = cycleOption(append([]string{""}, query.LogPhases...), l.filter.Phase, direction, "")
	case logPanelScope:
		l.filter.Scope = cycleOption(append([]string{""}, query.LogScopes...), l.filter.Scope, direction, "")
	}
}

func cycleOption(options []string, current string, direction int, fallback string) string {
	if len(options) == 0 {
		return fallback
	}
	index := 0
	for i, option := range options {
		if option == current {
			index = i
			break
		}
	}
	index += direction
	if index < 0 {
		index = len(options) - 1
	}
	if index >= len(options) {
		index = 0
	}
	return options[index]
}

func parseInt64(value string) int64 {
	var out int64
	for _, r := range value {
		if r < '0' || r > '9' {
			return 0
		}
		out = out*10 + int64(r-'0')
	}
	return out
}

func parseLogPanelTimes(l *LogsState) error {
	var since, until time.Time
	if text := strings.TrimSpace(l.sinceText); text != "" {
		parsed, err := parseTimestampInput(text)
		if err != nil {
			return fmt.Errorf("invalid since %q: %w", text, err)
		}
		since = parsed
	}
	if text := strings.TrimSpace(l.untilText); text != "" {
		parsed, err := parseTimestampInput(text)
		if err != nil {
			return fmt.Errorf("invalid until %q: %w", text, err)
		}
		until = parsed
	}
	if !since.IsZero() && !until.IsZero() && until.Before(since) {
		return errors.New("until must not be before since")
	}
	l.filter.Since = since
	l.filter.Until = until
	return nil
}

func (l *LogsState) applyPanel() bool {
	if err := parseLogPanelTimes(l); err != nil {
		l.panelError = err.Error()
		return false
	}
	l.panelError = ""
	l.panelEditing = false
	if l.filter.Since.IsZero() {
		l.sinceText = ""
	} else {
		l.sinceText = formatDisplayTime(l.filter.Since)
	}
	if l.filter.Until.IsZero() {
		l.untilText = ""
	} else {
		l.untilText = formatDisplayTime(l.filter.Until)
	}
	return true
}

func (l *LogsState) clearFilters() {
	l.filter = query.LogQuery{Source: query.LogSourceAll, AllRuns: true}
	l.sinceText = ""
	l.untilText = ""
}

func sourceBadgeText(source string) string {
	switch source {
	case "agent":
		return "agent"
	case "server":
		return "server"
	default:
		return source
	}
}
