package store

import (
	"context"
	"testing"
)

func TestEnumPathsUpsertAndList(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	row := EnumPath{
		Hostname: "api.example.com", Path: "/admin/v1",
		URL: "https://api.example.com/admin/v1", Kind: "content",
		StatusCode: 200, ContentType: "text/html", BodyBytes: 512,
		BaselineStatus: 404,
	}
	if err := db.UpsertEnumPath(ctx, row, 7); err != nil {
		t.Fatal(err)
	}
	// A second run re-records the same path: the row updates and the
	// first_run_id stamp stays with the discovering run.
	row.StatusCode = 403
	row.Kind = "route"
	if err := db.UpsertEnumPath(ctx, row, 8); err != nil {
		t.Fatal(err)
	}
	rows, err := db.ListEnumPaths(ctx, "api", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 {
		t.Fatalf("rows = %+v, want one", rows)
	}
	if rows[0].StatusCode != 403 || rows[0].Kind != "route" || rows[0].BaselineStatus != 404 {
		t.Fatalf("row not updated: %+v", rows[0])
	}
	delta, err := db.ListDelta(ctx, 7, "enum_path_new", "", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(delta) != 1 || delta[0].Kind != "enum_path_new" ||
		delta[0].Key != "https://api.example.com/admin/v1" ||
		delta[0].Detail != "403 route" {
		t.Fatalf("delta = %+v, want the enum_path_new row with status and kind", delta)
	}
	filtered, err := db.ListEnumPaths(ctx, "nomatch", 10)
	if err != nil || len(filtered) != 0 {
		t.Fatalf("filtered = %+v, err=%v; want empty", filtered, err)
	}
}
