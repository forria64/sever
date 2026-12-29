package query

import (
	"context"
	"errors"
	"testing"

	"github.com/forria64/sever/internal/config"
	"github.com/forria64/sever/internal/store"
)

func TestOptionsFromConfigUsesConfiguredLimits(t *testing.T) {
	cfg, err := config.LoadDefault()
	if err != nil {
		t.Fatalf("LoadDefault: %v", err)
	}
	opts := OptionsFromConfig(cfg)
	if opts.DefaultViewLimit <= 0 || opts.DefaultLogTail <= 0 ||
		opts.MaxSectionRecords <= 0 {
		t.Fatalf("options must be positive: %+v", opts)
	}
	if opts.DefaultViewLimit != cfg.Fetch.DefaultViewLimit ||
		opts.DefaultLogTail != cfg.Fetch.DefaultLogTail ||
		opts.MaxSectionRecords != cfg.Storage.MaxSectionRecords {
		t.Fatalf("options drifted from config: %+v", opts)
	}
}

func TestOpenMissingTargetDoesNotCreateDatabase(t *testing.T) {
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatalf("store.New: %v", err)
	}
	reader := New(st, Options{
		DefaultViewLimit: 10, DefaultLogTail: 10,
		MaxSectionRecords: 20,
	})
	if _, err := reader.OpenReadOnly(context.Background(), "missing.example"); !errors.Is(err, ErrNoStoredTarget) {
		t.Fatalf("OpenReadOnly missing target error = %v, want ErrNoStoredTarget", err)
	}
	exists, err := st.Exists("missing.example")
	if err != nil {
		t.Fatalf("Exists: %v", err)
	}
	if exists {
		t.Fatal("OpenReadOnly created a database for a missing target")
	}
}

func TestOpenReturnsUsableTarget(t *testing.T) {
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatalf("store.New: %v", err)
	}
	writer, err := st.Open(context.Background(), "example.com")
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	if err := writer.Close(); err != nil {
		t.Fatalf("Close writer: %v", err)
	}
	reader := New(st, Options{
		DefaultViewLimit: 10, DefaultLogTail: 10,
		MaxSectionRecords: 20,
	})
	target, err := reader.OpenReadOnly(context.Background(), "example.com")
	if err != nil {
		t.Fatalf("OpenReadOnly: %v", err)
	}
	defer func() { _ = target.Close() }()
	result, err := target.Section(context.Background(), "summary", SectionParams{})
	if err != nil {
		t.Fatalf("summary: %v", err)
	}
	if result.Summary == nil || result.Summary.Domain != "example.com" {
		t.Fatalf("summary payload wrong: %+v", result.Summary)
	}
}
