package query

import (
	"context"

	"github.com/forria64/sever/internal/store"
)

// Runs returns the newest run rows for the run picker.
func (t *Target) Runs(ctx context.Context, limit int) ([]store.Run, error) {
	if limit <= 0 {
		limit = t.options.maxSectionRecords()
	}
	if limit > t.options.maxSectionRecords() {
		limit = t.options.maxSectionRecords()
	}
	return t.db.ListRuns(ctx, limit)
}
