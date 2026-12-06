package jobs

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/forria/sever/internal/store"
)

// Progress is the handle stages use to report state and log events.
type Progress struct {
	Store  *store.DB
	RunID  int64
	Logger *slog.Logger
}

// SetStage updates the run's stage row. The counter pairs are
// semantically fixed per unit: hosts_* for host work, urls_* for URL
// work (scout archive discovery, surface pulse checks). Crawl pages
// go through SetPages, never through the urls slots.
func (p Progress) SetStage(ctx context.Context, stage string, hostsDone, hostsTotal, urlsDone, urlsTotal int) {
	if err := p.Store.SetRunStage(ctx, p.RunID, stage, hostsDone, hostsTotal, urlsDone, urlsTotal); err != nil {
		p.Logger.Error("progress update failed", "run_id", p.RunID, "error", err)
	}
}

// SetStageLabel advances only the stage name, keeping the counter
// pairs; see store.SetRunStageName.
func (p Progress) SetStageLabel(ctx context.Context, stage string) {
	if err := p.Store.SetRunStageName(ctx, p.RunID, stage); err != nil {
		p.Logger.Error("stage label update failed", "run_id", p.RunID, "error", err)
	}
}

// SetPages updates the crawled-page counters. The total is legitimately
// unknown during a crawl, so callers pass 0 and the display reads the
// pair as unbounded.
func (p Progress) SetPages(ctx context.Context, pagesDone, pagesTotal int) {
	if err := p.Store.SetRunPages(ctx, p.RunID, pagesDone, pagesTotal); err != nil {
		p.Logger.Error("pages progress failed", "run_id", p.RunID, "error", err)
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
