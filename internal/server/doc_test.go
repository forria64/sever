package server

import (
	"context"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// TestDocResourceCarriesUsageContract reads the embedded usage resource
// and pins the usage-only contract: tools, sections, delta kinds,
// refusal reasons, and boundaries are present; workflow coaching,
// row-level interpretation, and config internals are absent.
func TestDocResourceCarriesUsageContract(t *testing.T) {
	h := newHarness(t)
	out, err := h.server.readDoc(context.Background(), &mcp.ReadResourceRequest{})
	if err != nil {
		t.Fatalf("readDoc: %v", err)
	}
	if len(out.Contents) != 1 {
		t.Fatalf("contents %d, want 1", len(out.Contents))
	}
	content := out.Contents[0]
	if content.URI != docResourceURI {
		t.Fatalf("uri %q, want %q", content.URI, docResourceURI)
	}
	if content.MIMEType != "text/markdown" {
		t.Fatalf("mime type %q, want text/markdown", content.MIMEType)
	}
	text := content.Text
	if text == "" {
		t.Fatal("embedded doc is empty")
	}
	for _, tool := range []string{
		"scout", "list_targets", "target_status", "view_target", "logs",
		"log_event", "pull_bundles", "clear_targets",
	} {
		if !strings.Contains(text, "`"+tool+"`") {
			t.Fatalf("doc missing tool %q", tool)
		}
	}
	for _, section := range []string{
		"summary", "subdomains", "endpoints", "secrets", "versions",
		"pulse", "takeover", "mail_records", "cves", "source_health",
		"crawl_health", "catch_all", "delta", "scope", "specs",
		"spec_routes", "api_versions", "params", "id_shapes", "host_tags",
		"grammar", "resolution", "headers", "cookies", "auth_headers",
		"sinks", "cats", "researcher_headers", "enum_paths",
	} {
		if !strings.Contains(text, "`"+section+"`") {
			t.Fatalf("doc missing section %q", section)
		}
	}
	for _, want := range []string{
		"confirm=true", "overwrite=true", "no_runs", "invalid_domain",
		"invalid_scope", "invalid_headers", "invalid_dir", "invalid_input",
		"invalid_vocabulary", "unknown_section", "confirm_required",
		"`internal`", "`next_cursor`", "`ts`", "`done/total`", "`researcher_headers`",
		"recorded, never crawled", "never parse the message",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("doc missing %q", want)
		}
	}
	for _, forbidden := range []string{
		"The reading loop", "Start there; drill", "Column notes",
		"`BlobHash`", "`SizeBytes`", "`Rendered` flag", "baseline_status",
		"tlsrpt", "default.toml", "signatures/", "`transport`", "timestamp", "blobs",
	} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("doc carries forbidden non-usage content %q", forbidden)
		}
	}
}
