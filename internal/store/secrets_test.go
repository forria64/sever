package store

import (
	"context"
	"testing"
)

// TestSecretConfidencePersistence pins the storage path: the
// confidence grade lands in js_secrets and round-trips through
// ListSecrets, so triage reads a confidence signal without re-mining.
func TestSecretConfidencePersistence(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()

	if err := db.UpsertSecret(ctx, "github_token", "ghp_ABCDEFGH", "https://h.example.com/a.js", "fixed", 1); err != nil {
		t.Fatalf("UpsertSecret: %v", err)
	}
	if err := db.UpsertSecret(ctx, "jwt", "eyJhbGciOiJI", "https://h.example.com/b.js", "speculative", 1); err != nil {
		t.Fatalf("UpsertSecret: %v", err)
	}
	rows, err := db.ListSecrets(ctx, 10)
	if err != nil {
		t.Fatalf("ListSecrets: %v", err)
	}
	if len(rows) != 2 {
		t.Fatalf("rows = %d, want 2", len(rows))
	}
	byLabel := map[string]string{}
	for _, row := range rows {
		byLabel[row.Label] = row.Confidence
	}
	if byLabel["github_token"] != "fixed" || byLabel["jwt"] != "speculative" {
		t.Fatalf("confidence not persisted: %+v", rows)
	}
}
