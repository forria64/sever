package tui

import (
	"context"
	"testing"

	tea "charm.land/bubbletea/v2"

	"github.com/forria64/sever/internal/jobs"
	"github.com/forria64/sever/internal/query"
)

type fakeService struct {
	targets     []TargetRow
	targetsErr  error
	section     query.SectionResult
	sectionErr  error
	logsPage    query.LogsView
	logsErr     error
	runs        []query.Run
	runsErr     error
	status      jobs.Status
	statusErr   error
	hostDetail  query.HostDetail
	ipDetail    query.IPDetail
	detailOpts  query.DetailOptions
	lastLog     query.LogQuery
	lastSection string
	closed      bool
}

func (f *fakeService) Targets(context.Context) ([]TargetRow, error) {
	return f.targets, f.targetsErr
}

func (f *fakeService) Section(
	_ context.Context, _, section, _, _ string, _ int,
) (query.SectionResult, error) {
	f.lastSection = section
	return f.section, f.sectionErr
}

func (f *fakeService) Logs(
	_ context.Context, _ string, logQuery query.LogQuery,
) (query.LogsView, error) {
	f.lastLog = logQuery
	return f.logsPage, f.logsErr
}

func (f *fakeService) Runs(context.Context, string) ([]query.Run, error) {
	return f.runs, f.runsErr
}

func (f *fakeService) Status(context.Context, string) (jobs.Status, error) {
	return f.status, f.statusErr
}

func (f *fakeService) Hosts(context.Context, string, string, int) (query.HostList, error) {
	return query.HostList{}, nil
}

func (f *fakeService) HostDetail(
	_ context.Context, _, _ string, opts query.DetailOptions,
) (query.HostDetail, error) {
	f.detailOpts = opts
	return f.hostDetail, nil
}

func (f *fakeService) IPs(context.Context, string, string, int) (query.IPList, error) {
	return query.IPList{}, nil
}

func (f *fakeService) IPDetail(
	_ context.Context, _, _ string, opts query.DetailOptions,
) (query.IPDetail, error) {
	f.detailOpts = opts
	return f.ipDetail, nil
}

func (f *fakeService) SummaryView(ctx context.Context, domain string) (query.SummaryView, error) {
	f.lastSection = "summary"
	return query.SummaryView{Domain: domain, Apex: domain}, nil
}

func (f *fakeService) Close() error {
	f.closed = true
	return nil
}

func testTheme(dark bool) Theme {
	return newThemeFromSpec(defaultThemeSpec(), dark)
}

func newTestApp(t *testing.T, svc Service) *App {
	t.Helper()
	app := NewModel(svc, Options{Version: "11.0.0"})
	app.gen = 1
	app.width = 90
	app.height = 26
	app.targets.gen = 1
	app.targets.load = loadState[[]TargetRow]{status: loadLoaded, gen: 1}
	app.ensureVisible()
	return app
}

func textKey(text string) tea.KeyPressMsg {
	runes := []rune(text)
	code := rune(0)
	if len(runes) > 0 {
		code = runes[0]
	}
	return tea.KeyPressMsg{Code: code, Text: text}
}

func specialKey(code rune) tea.KeyPressMsg {
	return tea.KeyPressMsg{Code: code}
}

func runCmd(cmd tea.Cmd) []tea.Msg {
	var out []tea.Msg
	var walk func(tea.Cmd)
	walk = func(current tea.Cmd) {
		if current == nil {
			return
		}
		msg := current()
		if msg == nil {
			return
		}
		if batch, ok := msg.(tea.BatchMsg); ok {
			for _, sub := range batch {
				walk(sub)
			}
			return
		}
		out = append(out, msg)
	}
	walk(cmd)
	return out
}
