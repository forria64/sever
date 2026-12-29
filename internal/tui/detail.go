package tui

import (
	"github.com/forria64/sever/internal/jobs"
	"github.com/forria64/sever/internal/query"
)

// curatedTabs lists the four views the detail screen tab bar renders:
// summary, hosts, ips, and logs. Everything else lives in the hosts and
// ips detail cards, keyed by the entity that owns the evidence.
var curatedTabs = []string{
	"summary", "hosts", "ips", "logs",
}

// DetailState holds the target detail screen and its per-pane load state.
type DetailState struct {
	domain   string
	section  string
	tabIndex int
	metaGen  uint64
	status   loadState[jobs.Status]

	recordOpen   bool
	recordRow    tableRow
	recordCursor int
	recordOffset int

	logs LogsState

	hosts       HostsState
	ips         IPsState
	summaryGen  uint64
	summaryView loadState[query.SummaryView]
	summaryY    int
}

func newDetailState(domain string) DetailState {
	return DetailState{
		domain:   domain,
		section:  "summary",
		tabIndex: 0,
		logs:     newLogsState(),
	}
}

func (d *DetailState) syncTab() {
	for i, tab := range curatedTabs {
		if tab == d.section {
			d.tabIndex = i
			return
		}
	}
	d.tabIndex = 0
}

func sectionLabel(section string) string {
	switch section {
	case "hosts":
		return "Hosts"
	case "ips":
		return "IPs"
	case "summary":
		return "Summary"
	case "logs":
		return "Logs"
	}
	if spec, ok := query.LookupSection(section); ok {
		return spec.Label
	}
	return section
}
