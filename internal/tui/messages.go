package tui

import (
	"time"

	"github.com/forria64/sever/internal/jobs"
	"github.com/forria64/sever/internal/query"
)

type targetsLoadedMsg struct {
	gen  uint64
	rows []TargetRow
	err  error
	at   time.Time
}

type statusLoadedMsg struct {
	domain string
	gen    uint64
	status jobs.Status
	err    error
	at     time.Time
}

type runsLoadedMsg struct {
	domain string
	gen    uint64
	runs   []query.Run
	err    error
}

type linkClickedMsg struct {
	url string
}

type openErrorMsg struct {
	url string
	err error
}

// loadStatus is the explicit state of one asynchronous read pane.
type loadStatus int

const (
	loadIdle loadStatus = iota + 1
	loadLoading
	loadLoaded
	loadError
)

type loadState[T any] struct {
	status  loadStatus
	data    T
	err     error
	at      time.Time
	stale   bool
	hasData bool
	gen     uint64
}
