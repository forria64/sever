package store

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestParamAndIDShapeHostnameChangeReportsChangedDelta(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	run1, err := db.StartRun(ctx, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	param := PageParam{
		Name: "q", Location: "query", Hostname: "api.example.com",
		SourceURL: "https://api.example.com/",
	}
	if err := db.UpsertParam(ctx, param, run1); err != nil {
		t.Fatal(err)
	}
	shape := PageIDShape{
		Shape: "uuid", Prefix: "id-", Hostname: "api.example.com",
		SourceURL: "https://api.example.com/",
	}
	if err := db.UpsertIDShape(ctx, shape, run1); err != nil {
		t.Fatal(err)
	}
	run2, err := db.StartRun(ctx, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	param.Hostname = "www.example.com"
	if err := db.UpsertParam(ctx, param, run2); err != nil {
		t.Fatal(err)
	}
	shape.Hostname = "www.example.com"
	if err := db.UpsertIDShape(ctx, shape, run2); err != nil {
		t.Fatal(err)
	}
	params, err := db.ListDelta(ctx, run2, "param_changed", "", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(params) != 1 {
		t.Fatalf("param_changed rows = %+v, want one", params)
	}
	shapes, err := db.ListDelta(ctx, run2, "id_shape_changed", "", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(shapes) != 1 {
		t.Fatalf("id_shape_changed rows = %+v, want one", shapes)
	}
}

func TestCatCountGrowthReportsChangedDelta(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	run1, err := db.StartRun(ctx, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	cat := CatRow{URL: "https://example.com/", Name: "wordpress", Count: 1}
	if err := db.UpsertCat(ctx, cat, run1); err != nil {
		t.Fatal(err)
	}
	run2, err := db.StartRun(ctx, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := db.UpsertCat(ctx, cat, run2); err != nil {
		t.Fatal(err)
	}
	rows, err := db.ListDelta(ctx, run2, "cat_changed", "", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || !strings.Contains(rows[0].Detail, "2 https://example.com/") {
		t.Fatalf("cat_changed rows = %+v, want count and url detail", rows)
	}
}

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
