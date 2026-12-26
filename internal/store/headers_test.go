package store

import (
	"context"
	"testing"
)

func TestResearcherHeadersReplaceAndList(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()

	first := []ResearcherHeader{
		{Name: "X-B", Value: "two"},
		{Name: "X-A", Value: "one"},
	}
	if err := db.SetResearcherHeaders(ctx, first, 7); err != nil {
		t.Fatalf("SetResearcherHeaders: %v", err)
	}
	rows, err := db.ListResearcherHeaders(ctx, "", 10)
	if err != nil {
		t.Fatalf("ListResearcherHeaders: %v", err)
	}
	if len(rows) != 2 || rows[0].Name != "X-A" || rows[1].Name != "X-B" {
		t.Fatalf("headers = %+v, want sorted X-A then X-B", rows)
	}
	if rows[0].SetRunID != 7 || rows[0].Value != "one" {
		t.Fatalf("stored header = %+v", rows[0])
	}

	filtered, err := db.ListResearcherHeaders(ctx, "X-A", 10)
	if err != nil {
		t.Fatalf("filtered headers: %v", err)
	}
	if len(filtered) != 1 || filtered[0].Name != "X-A" {
		t.Fatalf("filtered headers = %+v", filtered)
	}

	replacement := []ResearcherHeader{{Name: "X-C", Value: "three"}}
	if err := db.SetResearcherHeaders(ctx, replacement, 8); err != nil {
		t.Fatalf("replace headers: %v", err)
	}
	all, err := db.ListAllResearcherHeaders(ctx)
	if err != nil {
		t.Fatalf("ListAllResearcherHeaders: %v", err)
	}
	if len(all) != 1 || all[0].Name != "X-C" || all[0].SetRunID != 8 {
		t.Fatalf("replacement headers = %+v", all)
	}

	if err := db.SetResearcherHeaders(ctx, nil, 9); err != nil {
		t.Fatalf("clear headers: %v", err)
	}
	all, err = db.ListAllResearcherHeaders(ctx)
	if err != nil {
		t.Fatalf("ListAllResearcherHeaders after clear: %v", err)
	}
	if len(all) != 0 {
		t.Fatalf("headers after clear = %+v, want none", all)
	}
}

func TestResearcherHeadersFilterEscapesLike(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	if err := db.SetResearcherHeaders(ctx, []ResearcherHeader{
		{Name: "X-Percent", Value: "50%"},
		{Name: "X-Usual", Value: "plain"},
	}, 1); err != nil {
		t.Fatalf("SetResearcherHeaders: %v", err)
	}
	for _, tc := range []struct {
		query string
		want  int
	}{
		{"%", 1},
		{"_", 0},
		{`\`, 0},
	} {
		t.Run(tc.query, func(t *testing.T) {
			rows, err := db.ListResearcherHeaders(ctx, tc.query, 10)
			if err != nil {
				t.Fatalf("ListResearcherHeaders(%q): %v", tc.query, err)
			}
			if len(rows) != tc.want {
				t.Fatalf("ListResearcherHeaders(%q) = %+v, want %d", tc.query, rows, tc.want)
			}
		})
	}
}
