package jobs

import (
	"context"
	"errors"

	"github.com/forria64/sever/internal/query"
)

// QueryStatus adapts Manager.StatusOf to the shared query status contract.
type QueryStatus struct {
	Manager *Manager
}

// LiveRunStatus reports the latest run id and live state.
func (s QueryStatus) LiveRunStatus(ctx context.Context, domain string) (query.LiveStatus, error) {
	if s.Manager == nil {
		return query.LiveStatus{}, nil
	}
	status, err := s.Manager.StatusOf(Domain(domain))
	if err != nil {
		if errors.Is(err, ErrNoRuns) {
			return query.LiveStatus{}, nil
		}
		return query.LiveStatus{}, err
	}
	return query.LiveStatus{RunID: status.RunID, State: status.State}, nil
}
