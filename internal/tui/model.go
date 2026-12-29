package tui

import (
	"context"

	"charm.land/bubbles/v2/spinner"
	tea "charm.land/bubbletea/v2"

	"github.com/forria64/sever/internal/jobs"
	"github.com/forria64/sever/internal/query"
)

type screenID int

const (
	screenTargets screenID = iota + 1
	screenDetail
)

type alertLevel int

const (
	alertWarning alertLevel = iota + 1
	alertError
)

type alert struct {
	level alertLevel
	text  string
}

type overlayID int

const (
	overlayNone overlayID = iota
	overlayHelp
	overlayFilterPanel
)

// Options tunes one TUI program instance.
type Options struct {
	Version       string
	ThemeMode     string
	Theme         ThemeSpec
	OpenURL       OpenURLFunc
	InitialDomain string
	PlainMode     bool
}

// App is the root Bubble Tea model.
type App struct {
	svc       Service
	open      OpenURLFunc
	theme     Theme
	themeSpec ThemeSpec
	themeMode string
	width     int
	height    int
	screen    screenID
	overlay   overlayID
	keys      keyMap
	version   string
	gen       uint64
	ctx       context.Context
	cancel    context.CancelFunc
	spinner   spinner.Model
	spinning  bool

	targets TargetsState
	detail  DetailState
	alerts  []alert

	helpOffset int
	toast      string
}

// nextGen allocates a monotonic generation id for async reads.
func (m *App) nextGen() uint64 {
	m.gen++
	if m.gen == 0 {
		m.gen = 1
	}
	return m.gen
}

// quit cancels in-flight reads and returns the Bubble Tea quit command.
func (m *App) quit() tea.Cmd {
	if m.cancel != nil {
		m.cancel()
	}
	return tea.Quit
}

func (m *App) readContext() context.Context {
	if m.ctx != nil {
		return m.ctx
	}
	return context.Background()
}

// NewModel builds the root model with the given service and options.
func NewModel(svc Service, opts Options) *App {
	version := opts.Version
	if version == "" {
		version = "0.0.0"
	}
	themeMode := opts.ThemeMode
	if themeMode == "" {
		themeMode = "auto"
	}
	dark := themeMode == "dark"
	themeSpec := opts.Theme.Resolved()
	open := opts.OpenURL
	if open == nil {
		open = systemOpen
	}
	theme := newThemeFromSpec(themeSpec, dark)
	theme.plain = theme.plain || opts.PlainMode
	ctx, cancel := context.WithCancel(context.Background())
	app := &App{
		svc:       svc,
		open:      open,
		theme:     theme,
		themeSpec: themeSpec,
		themeMode: themeMode,
		keys:      defaultKeys(),
		version:   version,
		ctx:       ctx,
		cancel:    cancel,
		spinner:   spinner.New(spinner.WithSpinner(spinner.MiniDot)),
		screen:    screenTargets,
		overlay:   overlayNone,
		targets: TargetsState{
			load: loadState[[]TargetRow]{status: loadLoading},
		},
	}
	if opts.InitialDomain != "" {
		app.screen = screenDetail
		app.detail = newDetailState(opts.InitialDomain)
		app.detail.metaGen = app.nextGen()
		app.detail.status = loadState[jobs.Status]{status: loadLoading, gen: app.detail.metaGen}
		app.detail.summaryGen = app.nextGen()
		app.detail.summaryView = loadState[query.SummaryView]{status: loadLoading, gen: app.detail.summaryGen}
	}
	return app
}

// Init starts the first reads and theme detection.
func (m *App) Init() tea.Cmd {
	m.targets.gen = m.nextGen()
	m.targets.load = loadState[[]TargetRow]{status: loadLoading, gen: m.targets.gen}
	m.spinning = true
	cmds := []tea.Cmd{
		loadTargetsCmd(m.readContext(), m.svc, m.targets.gen),
		m.spinner.Tick,
	}
	if !m.theme.plain {
		cmds = append(cmds, tea.RequestBackgroundColor)
	}
	if m.screen == screenDetail && m.detail.domain != "" {
		gen := m.detail.metaGen
		cmds = append(cmds,
			loadStatusCmd(m.readContext(), m.svc, m.detail.domain, gen),
			loadSummaryViewCmd(m.readContext(), m.svc, m.detail.domain, m.detail.summaryGen),
		)
	}
	return tea.Batch(cmds...)
}

func (m *App) layout() frameLayout {
	return computeLayout(m.width, m.height, m.screen == screenDetail)
}

func (m *App) visibleTableRows() int {
	layout := m.layout()
	if layout.TooSmall {
		return 1
	}
	lines := layout.Body.H - 2
	if lines < 1 {
		return 1
	}
	return lines
}

// cardVisibleRows is the fixed card content height: the card occupies
// the whole layout body, so the window is the body minus frame and
// hint line.
func (m *App) cardVisibleRows() int {
	visible := cardHeight(m.layout()) - 3
	if visible < 1 {
		return 1
	}
	return visible
}

func clampOffset(cursor, offset, visible int) int {
	if visible < 1 {
		visible = 1
	}
	if cursor < 0 {
		cursor = 0
	}
	if offset < 0 {
		offset = 0
	}
	if cursor < offset {
		offset = cursor
	}
	if cursor >= offset+visible {
		offset = cursor - visible + 1
	}
	return offset
}
