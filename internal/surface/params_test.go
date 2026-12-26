package surface

import (
	"testing"

	"github.com/forria64/sever/internal/extract"
	"github.com/forria64/sever/internal/store"
)

func TestExtractURLParams(t *testing.T) {
	hits := extract.ExtractURLParams("https://example.com/search?q=one&page=2&q=dup")
	if len(hits) != 2 {
		t.Fatalf("hits = %+v, want two unique query params", hits)
	}
	seen := map[string]bool{}
	for _, hit := range hits {
		if hit.Location != extract.ParamLocationQuery {
			t.Fatalf("location = %q", hit.Location)
		}
		seen[hit.Name] = true
	}
	if !seen["q"] || !seen["page"] {
		t.Fatalf("hits = %+v, want q and page", hits)
	}
	if hits := extract.ExtractURLParams("https://example.com/"); hits != nil {
		t.Fatalf("no query params expected, got %+v", hits)
	}
}

func TestExtractPathParams(t *testing.T) {
	names := extract.ExtractPathParams("/users/:id/orders/{order_id}/*rest")
	want := map[string]bool{"id": true, "order_id": true, "rest": true}
	if len(names) != len(want) {
		t.Fatalf("names = %v, want %v", names, want)
	}
	for _, name := range names {
		if !want[name] {
			t.Fatalf("unexpected path param %q", name)
		}
	}
}

func TestFillPageParamsSkipsExistingEntries(t *testing.T) {
	pageURL := "https://example.com/12345/?q=1"
	page := store.Page{
		Hostname: "example.com",
		URL:      pageURL,
		Params: []store.PageParam{{
			Name: "q", Location: extract.ParamLocationQuery,
			Hostname: "example.com", SourceURL: pageURL,
		}},
		IDShapes: []store.PageIDShape{{
			Shape:    extract.IDShapeSequential,
			Hostname: "example.com", SourceURL: pageURL,
		}},
	}
	crawler := &Crawler{Limits: Limits{MaxParams: 10, MaxIDShapes: 10}}
	crawler.fillPageParams(&page, pageURL, []string{pageURL})
	if len(page.Params) != 1 || len(page.IDShapes) != 1 {
		t.Fatalf("existing entries duplicated: params %+v shapes %+v",
			page.Params, page.IDShapes)
	}
	crawler.fillPageParams(&page, pageURL,
		[]string{"https://example.com/12345/?x=2"})
	if len(page.Params) != 2 || page.Params[1].Name != "x" {
		t.Fatalf("new link param not added: %+v", page.Params)
	}
	if len(page.IDShapes) != 1 {
		t.Fatalf("shape set duplicated: %+v", page.IDShapes)
	}
}
