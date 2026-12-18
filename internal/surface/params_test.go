package surface

import "testing"

func TestExtractURLParams(t *testing.T) {
	hits := ExtractURLParams("https://example.com/search?q=one&page=2&q=dup")
	if len(hits) != 2 {
		t.Fatalf("hits = %+v, want two unique query params", hits)
	}
	seen := map[string]bool{}
	for _, hit := range hits {
		if hit.Location != ParamLocationQuery {
			t.Fatalf("location = %q", hit.Location)
		}
		seen[hit.Name] = true
	}
	if !seen["q"] || !seen["page"] {
		t.Fatalf("hits = %+v, want q and page", hits)
	}
	if hits := ExtractURLParams("https://example.com/"); hits != nil {
		t.Fatalf("no query params expected, got %+v", hits)
	}
}

func TestExtractPathParams(t *testing.T) {
	names := ExtractPathParams("/users/:id/orders/{order_id}/*rest")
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
