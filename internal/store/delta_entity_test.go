package store

import (
	"context"
	"testing"
	"time"
)

func TestEntityDeltaAndKindCounts(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	runID, err := db.StartRun(ctx, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := db.UpsertParam(ctx, PageParam{
		Name: "q", Location: "query", Hostname: "api.example.com",
		SourceURL: "https://api.example.com/",
	}, runID); err != nil {
		t.Fatal(err)
	}
	if err := db.UpsertIDShape(ctx, PageIDShape{
		Shape: "uuid", Prefix: "id-", Hostname: "api.example.com",
		SourceURL: "https://api.example.com/",
	}, runID); err != nil {
		t.Fatal(err)
	}
	if err := db.UpsertParam(ctx, PageParam{
		Name: "page", Location: "query", Hostname: "api.example.com",
		SourceURL: "https://api.example.com/",
	}, runID+1); err != nil {
		t.Fatal(err)
	}
	hostRows, err := db.HostDeltaRows(ctx, runID, "api.example.com", 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(hostRows) == 0 {
		t.Fatal("host delta rows empty")
	}
	for _, row := range hostRows {
		if row.Kind == "param_changed" || row.Kind == "id_shape_changed" {
			t.Fatalf("unexpected changed kind on insert: %+v", row)
		}
	}
	counts, err := db.DeltaKindCounts(ctx, runID)
	if err != nil {
		t.Fatal(err)
	}
	if len(counts) == 0 {
		t.Fatal("kind counts empty")
	}
}
