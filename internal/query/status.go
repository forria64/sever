package query

import "context"

// LiveStatus is the minimal live run status shared by TUI and MCP.
type LiveStatus struct {
	RunID int64
	State string
}

// StatusProvider reports the live state of a target's latest run.
type StatusProvider interface {
	LiveRunStatus(ctx context.Context, domain string) (LiveStatus, error)
}
