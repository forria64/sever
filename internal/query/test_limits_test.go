package query

import (
	"testing"

	"github.com/forria64/sever/internal/store"
)

func configureTestLogLimits(t *testing.T, st *store.Store) {
	t.Helper()
	if err := st.SetLogLimits(store.LogLimits{
		MaxEntryBytes: 1 << 20, MaxAgentEventChars: 1024,
		MaxRefs: 1000, MaxRefBytes: 1 << 20,
	}); err != nil {
		t.Fatal(err)
	}
}
