// Package stagekit holds the small seam shared by pipeline stages:
// the progress interface and the host and error helpers that more
// than one stage package needs.
package stagekit

import "context"

// Progress is the stage reporting contract a runner passes to a
// stage driver.
type Progress interface {
	SetStage(ctx context.Context, stage string, done, total int)
	Logf(ctx context.Context, stage, level, host, event, format string, args ...any)
}
