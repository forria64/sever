package fetch

import (
	"bytes"
	"context"
	"net/http"
	"strconv"
	"testing"
)

func TestTruncationFlagTracksBodyCap(t *testing.T) {
	server, client := testServer(t, func(w http.ResponseWriter, r *http.Request) {
		size, err := strconv.Atoi(r.URL.Query().Get("size"))
		if err != nil || size < 0 {
			size = 0
		}
		_, _ = w.Write(bytes.Repeat([]byte("x"), size))
	})
	ctx := context.Background()

	t.Run("Get exact cap", func(t *testing.T) {
		result, err := client.Get(ctx, server.URL+"/?size=64")
		if err != nil {
			t.Fatalf("Get exact cap: %v", err)
		}
		if result.Truncated || len(result.Body) != 64 {
			t.Fatalf("Get exact cap = truncated %t, len %d",
				result.Truncated, len(result.Body))
		}
	})
	t.Run("Get over cap", func(t *testing.T) {
		result, err := client.Get(ctx, server.URL+"/?size=65")
		if err != nil {
			t.Fatalf("Get over cap: %v", err)
		}
		if !result.Truncated || len(result.Body) != 64 {
			t.Fatalf("Get over cap = truncated %t, len %d",
				result.Truncated, len(result.Body))
		}
	})
	t.Run("GetWithCap exact cap", func(t *testing.T) {
		result, err := client.GetWithCap(ctx, server.URL+"/?size=10", 10)
		if err != nil {
			t.Fatalf("GetWithCap exact cap: %v", err)
		}
		if result.Truncated || len(result.Body) != 10 {
			t.Fatalf("GetWithCap exact cap = truncated %t, len %d",
				result.Truncated, len(result.Body))
		}
	})
	t.Run("GetWithCap over cap", func(t *testing.T) {
		result, err := client.GetWithCap(ctx, server.URL+"/?size=11", 10)
		if err != nil {
			t.Fatalf("GetWithCap over cap: %v", err)
		}
		if !result.Truncated || len(result.Body) != 10 {
			t.Fatalf("GetWithCap over cap = truncated %t, len %d",
				result.Truncated, len(result.Body))
		}
	})
	t.Run("GetNoFollow exact cap", func(t *testing.T) {
		result, err := client.GetNoFollow(ctx, server.URL+"/?size=64")
		if err != nil {
			t.Fatalf("GetNoFollow exact cap: %v", err)
		}
		if result.Truncated || len(result.Body) != 64 {
			t.Fatalf("GetNoFollow exact cap = truncated %t, len %d",
				result.Truncated, len(result.Body))
		}
	})
	t.Run("GetNoFollow over cap", func(t *testing.T) {
		result, err := client.GetNoFollow(ctx, server.URL+"/?size=65")
		if err != nil {
			t.Fatalf("GetNoFollow over cap: %v", err)
		}
		if !result.Truncated || len(result.Body) != 64 {
			t.Fatalf("GetNoFollow over cap = truncated %t, len %d",
				result.Truncated, len(result.Body))
		}
	})
}
