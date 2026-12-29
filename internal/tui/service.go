// Package tui implements the read-only terminal evidence browser.
package tui

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"sync"

	"github.com/forria64/sever/internal/jobs"
	"github.com/forria64/sever/internal/query"
)

// TargetRow is one row of the targets screen.
type TargetRow struct {
	Domain    string
	State     string
	StartedAt string
	Error     string
}

// Service is the read-only data port consumed by the TUI model.
type Service interface {
	Targets(ctx context.Context) ([]TargetRow, error)
	Logs(ctx context.Context, domain string, logQuery query.LogQuery) (query.LogsView, error)
	Runs(ctx context.Context, domain string) ([]query.Run, error)
	Status(ctx context.Context, domain string) (jobs.Status, error)
	Hosts(ctx context.Context, domain, search string, limit int) (query.HostList, error)
	HostDetail(ctx context.Context, domain, host string, opts query.DetailOptions) (query.HostDetail, error)
	IPs(ctx context.Context, domain, search string, limit int) (query.IPList, error)
	IPDetail(ctx context.Context, domain, ip string, opts query.DetailOptions) (query.IPDetail, error)
	SummaryView(ctx context.Context, domain string) (query.SummaryView, error)
	Close() error
}

// TargetLister lists stored target domains. The composition root passes
// the target store, which satisfies this port without the TUI package
// importing the store foundation.
type TargetLister interface {
	List() ([]string, error)
}

// NewService builds the store-backed Service used by local and SSH TUI
// programs.
func NewService(targets TargetLister, reader *query.Reader) Service {
	return &storeService{
		targets: targets,
		reader:  reader,
		handles: map[string]*query.Target{},
	}
}

type storeService struct {
	targets TargetLister
	reader  *query.Reader

	mu      sync.Mutex
	handles map[string]*query.Target
}

func (s *storeService) target(ctx context.Context, domain string) (*query.Target, error) {
	s.mu.Lock()
	if handle, ok := s.handles[domain]; ok {
		if handle.IsCurrent() {
			s.mu.Unlock()
			return handle, nil
		}
		_ = handle.Close()
		delete(s.handles, domain)
	}
	s.mu.Unlock()
	handle, err := s.reader.OpenReadOnly(ctx, domain)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if existing, ok := s.handles[domain]; ok {
		if existing.IsCurrent() {
			_ = handle.Close()
			return existing, nil
		}
		_ = existing.Close()
	}
	s.handles[domain] = handle
	return handle, nil
}

func (s *storeService) Targets(ctx context.Context) ([]TargetRow, error) {
	domains, err := s.targets.List()
	if err != nil {
		return nil, fmt.Errorf("listing targets: %w", err)
	}
	sort.Strings(domains)
	rows := make([]TargetRow, 0, len(domains))
	for _, domain := range domains {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		status, statusErr := s.Status(ctx, domain)
		if statusErr != nil {
			rows = append(rows, TargetRow{
				Domain: domain,
				State:  "error",
				Error:  statusErr.Error(),
			})
			continue
		}
		rows = append(rows, TargetRow{
			Domain:    sanitizeText(status.Domain),
			State:     sanitizeText(status.State),
			StartedAt: sanitizeText(status.StartedAt),
		})
	}
	return rows, nil
}

func (s *storeService) Logs(
	ctx context.Context, domain string, logQuery query.LogQuery,
) (query.LogsView, error) {
	target, err := s.target(ctx, domain)
	if err != nil {
		return query.LogsView{}, err
	}
	return target.LogsQuery(ctx, logQuery)
}

func (s *storeService) Runs(ctx context.Context, domain string) ([]query.Run, error) {
	target, err := s.target(ctx, domain)
	if err != nil {
		return nil, err
	}
	return target.Runs(ctx, 0)
}

func (s *storeService) Hosts(ctx context.Context, domain, search string, limit int) (query.HostList, error) {
	target, err := s.target(ctx, domain)
	if err != nil {
		return query.HostList{}, err
	}
	return target.Hosts(ctx, search, limit)
}

func (s *storeService) HostDetail(
	ctx context.Context, domain, host string, opts query.DetailOptions,
) (query.HostDetail, error) {
	target, err := s.target(ctx, domain)
	if err != nil {
		return query.HostDetail{}, err
	}
	return target.HostDetail(ctx, host, opts)
}

func (s *storeService) IPs(ctx context.Context, domain, search string, limit int) (query.IPList, error) {
	target, err := s.target(ctx, domain)
	if err != nil {
		return query.IPList{}, err
	}
	return target.IPs(ctx, search, limit)
}

func (s *storeService) IPDetail(
	ctx context.Context, domain, ip string, opts query.DetailOptions,
) (query.IPDetail, error) {
	target, err := s.target(ctx, domain)
	if err != nil {
		return query.IPDetail{}, err
	}
	return target.IPDetail(ctx, ip, opts)
}

func (s *storeService) SummaryView(ctx context.Context, domain string) (query.SummaryView, error) {
	target, err := s.target(ctx, domain)
	if err != nil {
		return query.SummaryView{}, err
	}
	return target.SummaryView(ctx)
}

func (s *storeService) Status(ctx context.Context, domain string) (jobs.Status, error) {
	target, err := s.target(ctx, domain)
	if err != nil {
		if errors.Is(err, query.ErrNoStoredTarget) {
			return jobs.Status{Domain: sanitizeText(domain), State: "no_runs"}, nil
		}
		return jobs.Status{}, err
	}
	run, err := target.LatestRun(ctx)
	if err != nil {
		return jobs.Status{}, err
	}
	if run == nil {
		return jobs.Status{Domain: sanitizeText(domain), State: "no_runs"}, nil
	}
	return jobs.Status{
		Domain: sanitizeText(domain), RunID: run.ID, State: sanitizeText(run.State),
		Stage: sanitizeText(run.Stage), Done: run.Done, Total: run.Total,
		StartedAt: sanitizeText(run.StartedAt),
	}, nil
}

func (s *storeService) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var errs []error
	for domain, handle := range s.handles {
		if err := handle.Close(); err != nil {
			errs = append(errs, fmt.Errorf("closing %s: %w", domain, err))
		}
		delete(s.handles, domain)
	}
	return errors.Join(errs...)
}
