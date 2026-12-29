package query

import (
	"context"
	"fmt"
	"time"

	"github.com/forria64/sever/internal/store"
)

// LogQuery is the presenter-neutral target log filter set.
type LogQuery struct {
	Run        int64
	AllRuns    bool
	LatestOnly bool
	Source     string
	Phase      string
	Scope      string
	Target     string
	Query      string
	Since      time.Time
	Until      time.Time
	Cursor     int64
	Limit      int
}

// LogsQuery resolves log defaults and returns one recent-first page from
// the shared target log query used by TUI and MCP surfaces.
func (t *Target) LogsQuery(ctx context.Context, q LogQuery) (LogsView, error) {
	if q.Limit < 0 {
		return LogsView{}, fmt.Errorf("log limit must not be negative, got %d", q.Limit)
	}
	if q.Cursor < 0 {
		return LogsView{}, fmt.Errorf("log cursor must not be negative, got %d", q.Cursor)
	}
	if q.Run > 0 && q.AllRuns {
		return LogsView{}, fmt.Errorf("log query cannot combine run with all_runs")
	}
	source := q.Source
	if source == "" {
		source = store.LogSourceAll
	}
	limit := q.Limit
	max := t.options.maxSectionRecords()
	if limit == 0 {
		limit = t.options.DefaultLogTail
		if limit <= 0 {
			limit = max
		}
	}
	if limit > max {
		limit = max
	}
	var serverRunID *int64
	if q.Run > 0 && !q.AllRuns {
		runID := q.Run
		serverRunID = &runID
	} else if q.Run == 0 && q.LatestOnly {
		runID, ok, runErr := t.latestRunIDIfAny(ctx)
		if runErr != nil {
			return LogsView{}, runErr
		}
		if ok {
			serverRunID = &runID
		}
	}
	events, hasMore, err := t.db.ListLogEvents(ctx, store.LogFilter{
		Source:      source,
		ServerRunID: serverRunID,
		Phase:       q.Phase,
		Scope:       q.Scope,
		Target:      q.Target,
		Query:       q.Query,
		Since:       q.Since,
		Until:       q.Until,
		Cursor:      q.Cursor,
		Limit:       limit,
	})
	if err != nil {
		return LogsView{}, err
	}
	view := LogsView{Events: events, Truncated: hasMore}
	if hasMore && len(events) > 0 {
		next := events[len(events)-1].ID
		view.NextCursor = &next
	}
	return view, nil
}

// LogsAll returns all-run, all-source logs for one search page.
func (t *Target) LogsAll(ctx context.Context, search string, cursor int64, limit int) (LogsView, error) {
	return t.LogsQuery(ctx, LogQuery{
		Source: store.LogSourceAll, Query: search, Cursor: cursor, Limit: limit,
	})
}
