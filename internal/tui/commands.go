package tui

import (
	"context"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/forria64/sever/internal/jobs"
)

const readTimeout = 5 * time.Second

func runRead[T any](ctx context.Context, read func(context.Context) (T, error), wrap func(T, error) tea.Msg) tea.Cmd {
	return func() tea.Msg {
		readCtx, cancel := context.WithTimeout(ctx, readTimeout)
		defer cancel()
		value, err := read(readCtx)
		return wrap(value, err)
	}
}

func loadTargetsCmd(ctx context.Context, svc Service, gen uint64) tea.Cmd {
	return runRead(ctx,
		func(ctx context.Context) ([]TargetRow, error) { return svc.Targets(ctx) },
		func(rows []TargetRow, err error) tea.Msg {
			return targetsLoadedMsg{gen: gen, rows: rows, err: err, at: time.Now()}
		},
	)
}

func loadStatusCmd(ctx context.Context, svc Service, domain string, gen uint64) tea.Cmd {
	return runRead(ctx,
		func(ctx context.Context) (jobs.Status, error) { return svc.Status(ctx, domain) },
		func(status jobs.Status, err error) tea.Msg {
			return statusLoadedMsg{domain: domain, gen: gen, status: status, err: err, at: time.Now()}
		},
	)
}

func openLinkCmd(open OpenURLFunc, url string) tea.Cmd {
	safe, ok := safeURL(url)
	if !ok {
		return nil
	}
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), openTimeout)
		defer cancel()
		if err := open(ctx, safe); err != nil {
			return openErrorMsg{url: safe, err: err}
		}
		return nil
	}
}
