package jobs

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/forria64/sever/internal/store"
)

// Progress is the handle stages use to report state and log events.
type Progress struct {
	Store  *store.DB
	RunID  int64
	Domain string
	Scope  *store.LogScopeResolver
	Logger *slog.Logger
}

// SetStage updates the run's stage row: the stage name plus one
// reusable done/total counter whose meaning follows the stage name.
// Zero means not reported, never verified absence.
func (p Progress) SetStage(ctx context.Context, stage string, done, total int) {
	if err := p.Store.SetRunStage(ctx, p.RunID, stage, done, total); err != nil {
		p.logError("progress update failed", err)
	}
}

// Log appends one run log event with scope derived like agent entries.
func (p Progress) Log(ctx context.Context, stage, level, host, event, detail string) {
	scopeVerdict := store.LogScopePassive
	resolver := p.Scope
	if resolver == nil && p.Store != nil && p.Domain != "" {
		resolver = p.Store.NewLogScopeResolver(p.Domain)
	}
	if resolver != nil && strings.TrimSpace(host) != "" {
		verdict, err := resolver.ForTarget(ctx, host)
		if err != nil {
			p.logError("log scope failed", err)
		} else {
			scopeVerdict = verdict
		}
	}
	if _, err := p.Store.AppendLogEvent(ctx, store.LogAppend{
		Source: store.LogSourceServer, RunID: p.RunID, TS: time.Now(),
		Phase: store.LogPhaseScout, Stage: stage, Level: level,
		Target: host, Event: event, Observed: detail, Scope: scopeVerdict,
	}); err != nil {
		p.logError("log event failed", err)
	}
}

func (p Progress) logError(message string, err error) {
	if p.Logger == nil {
		return
	}
	p.Logger.Error(message, "run_id", p.RunID, "error", err)
}

// Logf appends one formatted run log event.
func (p Progress) Logf(ctx context.Context, stage, level, host, event, format string, args ...any) {
	p.Log(ctx, stage, level, host, event, fmt.Sprintf(format, args...))
}
