package jobs

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/forria64/sever/internal/store"
)

// Progress is the handle stages use to report state and log events.
type Progress struct {
	Store  *store.DB
	RunID  int64
	Logger *slog.Logger
}

// SetStage updates the run's stage row: the stage name plus one
// reusable done/total counter whose meaning follows the stage name.
// Zero means not reported, never verified absence.
func (p Progress) SetStage(ctx context.Context, stage string, done, total int) {
	if err := p.Store.SetRunStage(ctx, p.RunID, stage, done, total); err != nil {
		p.Logger.Error("progress update failed", "run_id", p.RunID, "error", err)
	}
}

// Log appends one run log event.
func (p Progress) Log(ctx context.Context, stage, level, host, event, detail string) {
	if err := p.Store.AddLogEvent(ctx, p.RunID, time.Now(), stage, level, host, event, detail); err != nil {
		p.Logger.Error("log event failed", "run_id", p.RunID, "error", err)
	}
}

// Logf appends one formatted run log event.
func (p Progress) Logf(ctx context.Context, stage, level, host, event, format string, args ...any) {
	p.Log(ctx, stage, level, host, event, fmt.Sprintf(format, args...))
}
