package surface

import "testing"

func TestExtractIDShapes(t *testing.T) {
	text := "id=018f0f6c-3d5a-7b1e-9c2d-4f6a7b8c9d0e /orders/1234567890/detail"
	hits := ExtractIDShapes(text)
	var sawUUIDv7, sawSequential bool
	for _, hit := range hits {
		switch hit.Shape {
		case IDShapeUUIDv7:
			sawUUIDv7 = true
			if hit.Prefix != "018f0f6c" {
				t.Fatalf("uuidv7 prefix = %q, want 018f0f6c", hit.Prefix)
			}
		case IDShapeSequential:
			sawSequential = true
		}
	}
	if !sawUUIDv7 || !sawSequential {
		t.Fatalf("missing shapes in %+v", hits)
	}
}

// TestExtractIDShapesSequentialNeedsPathPosition pins the noise
// threshold: numbers in query values, free text, or short segments
// (years, counts) are not ID shapes.
func TestExtractIDShapesSequentialNeedsPathPosition(t *testing.T) {
	for _, text := range []string{
		"other=1234567890",
		"we served 1234567890 customers",
		"/blog/2024/",
		"/items/42",
		"/items/1234",
		"?id=1234567890",
	} {
		hits := ExtractIDShapes(text)
		for _, hit := range hits {
			if hit.Shape == IDShapeSequential {
				t.Fatalf("text %q matched sequential: %+v", text, hits)
			}
		}
	}
}

func TestExtractIDShapesSkipsNonV7UUID(t *testing.T) {
	hits := ExtractIDShapes("id=550e8400-e29b-41d4-a716-446655440000")
	for _, hit := range hits {
		if hit.Shape == IDShapeUUIDv7 {
			t.Fatalf("uuidv4 mislabeled as uuidv7: %+v", hit)
		}
	}
}

func TestExtractULIDShape(t *testing.T) {
	hits := ExtractIDShapes("01ARZ3NDEKTSV4RRFFQ69G5FAV")
	found := false
	for _, hit := range hits {
		if hit.Shape == IDShapeULID {
			found = true
		}
	}
	if !found {
		t.Fatalf("ULID not detected: %+v", hits)
	}
}
