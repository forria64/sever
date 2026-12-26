package extract

import (
	"testing"

	"github.com/forria64/sever/internal/signatures"
)

func loadTestSets(t *testing.T) *signatures.Sets {
	t.Helper()
	return shippedSurfaceSets(t)
}
