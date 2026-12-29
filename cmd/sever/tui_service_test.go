package main

import (
	"context"
	"testing"
	"time"

	"github.com/forria64/sever/internal/config"
	"github.com/forria64/sever/internal/query"
	"github.com/forria64/sever/internal/store"
	"github.com/forria64/sever/internal/tui"
)

func TestTUIStoreServiceAdapterReadsTargets(t *testing.T) {
	cfg, err := config.LoadDefault()
	if err != nil {
		t.Fatalf("LoadDefault: %v", err)
	}
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatalf("store.New: %v", err)
	}
	ctx := context.Background()
	writer, err := st.Open(ctx, "example.com")
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	runID, err := writer.StartRun(ctx, time.Now())
	if err != nil {
		t.Fatalf("StartRun: %v", err)
	}
	if err := writer.Close(); err != nil {
		t.Fatalf("close writer: %v", err)
	}
	svc := tui.NewService(st, query.New(st, query.OptionsFromConfig(cfg)))
	defer func() { _ = svc.Close() }()

	rows, err := svc.Targets(ctx)
	if err != nil {
		t.Fatalf("Targets: %v", err)
	}
	if len(rows) != 1 || rows[0].Domain != "example.com" || rows[0].State != "running" {
		t.Fatalf("targets = %+v", rows)
	}
	status, err := svc.Status(ctx, "example.com")
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if status.RunID != runID || status.State != "running" {
		t.Fatalf("status = %+v, want run %d", status, runID)
	}
	if err := svc.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
}
