package query

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestHostDetailNotFound(t *testing.T) {
	target, _ := testTarget(t)
	_, err := target.HostDetail(context.Background(), "missing.example.com", DetailOptions{})
	if !errors.Is(err, ErrRecordNotFound) {
		t.Fatalf("HostDetail error = %v, want ErrRecordNotFound", err)
	}
	_, err = target.IPDetail(context.Background(), "203.0.113.99", DetailOptions{})
	if !errors.Is(err, ErrRecordNotFound) {
		t.Fatalf("IPDetail error = %v, want ErrRecordNotFound", err)
	}
}

func TestHostDetailGroupTotalsAndPaging(t *testing.T) {
	target, writer := testTarget(t)
	ctx := context.Background()
	if err := writer.UpsertSubdomain(ctx, "api.example.com", []string{"crt.sh"}, time.Now(), 1); err != nil {
		t.Fatal(err)
	}
	for _, endpoint := range []string{"/a", "/b", "/c"} {
		if err := writer.UpsertEndpoint(ctx, endpoint, "https://api.example.com/app.js", true, 1); err != nil {
			t.Fatal(err)
		}
	}
	overview, err := target.HostDetail(ctx, "api.example.com", DetailOptions{Group: "", Limit: 1})
	if err != nil {
		t.Fatal(err)
	}
	var endpoints *GroupView
	for i := range overview.Groups {
		if overview.Groups[i].Key == "endpoints" {
			endpoints = &overview.Groups[i]
		}
	}
	if endpoints == nil {
		t.Fatalf("endpoints group missing: %+v", overview.Groups)
	}
	if endpoints.Total != 3 || len(endpoints.Rows) != 1 || endpoints.Skipped != 2 {
		t.Fatalf("overview endpoints = %+v", endpoints)
	}
	page, err := target.HostDetail(ctx, "api.example.com", DetailOptions{Group: "endpoints", Limit: 2, Cursor: 0})
	if err != nil {
		t.Fatal(err)
	}
	if page.Groups[0].Key != "identity" {
		t.Fatalf("identity group missing: %+v", page.Groups)
	}
	var endpointsPage *GroupView
	for i := range page.Groups {
		if page.Groups[i].Key == "endpoints" {
			endpointsPage = &page.Groups[i]
		}
	}
	if endpointsPage == nil || len(endpointsPage.Rows) != 2 {
		t.Fatalf("endpoint page = %+v", page.Groups)
	}
	if endpointsPage.NextCursor == nil || *endpointsPage.NextCursor != 2 {
		t.Fatalf("endpoint next cursor = %+v", endpointsPage)
	}
}

func TestHostDetailChangesGroupAndDeltaCounts(t *testing.T) {
	target, writer := testTarget(t)
	ctx := context.Background()
	runID, err := writer.StartRun(ctx, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := writer.UpsertSubdomain(ctx, "api.example.com", []string{"crt.sh"}, time.Now(), runID); err != nil {
		t.Fatal(err)
	}
	if err := writer.UpsertEndpoint(ctx, "/login", "https://api.example.com/app.js", true, runID); err != nil {
		t.Fatal(err)
	}
	detail, err := target.HostDetail(ctx, "api.example.com", DetailOptions{})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, group := range detail.Groups {
		if group.Key == "changes" && len(group.Rows) > 0 {
			found = true
		}
	}
	if !found {
		t.Fatalf("host detail missing changes group: %+v", detail.Groups)
	}
	summary, err := target.SummaryView(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(summary.DeltaCounts) == 0 {
		t.Fatal("summary delta counts empty")
	}
	if summary.Counts.Hosts != 1 || summary.Counts.Endpoints != 1 {
		t.Fatalf("summary counts = %+v", summary.Counts)
	}
}
