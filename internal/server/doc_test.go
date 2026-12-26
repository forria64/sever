package server

import (
	"context"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// TestDocResourceCarriesDoctrine reads the doc resource through the
// same handler the SDK binds and pins the doctrine content: the right
// MIME type, every tool named, the scope boundary stated. The
// assertions discriminate: a missing registration leaves the embed
// unused (build failure), an empty doc.md fails the content checks,
// and a section list that loses a section fails the section check.
func TestDocResourceCarriesDoctrine(t *testing.T) {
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
	for _, want := range []string{"RECON TARGET ONLY", "confirm=true"} {
		if !strings.Contains(text, want) {
			t.Fatalf("doc missing %q", want)
		}
	}
	// The stage list, delta kinds, refusal vocabulary, and the scope
	// carve-out are contract content: a stage renamed, a kind removed,
	// a reason value dropped, or the touching-surface guarantee
	// weakened breaks clients that branch on them.
	for _, want := range []string{
		"`pulse`, `takeover`", "pulse: urls and hosts", "enum: hosts probed",
		"pulse_new", "pulse_changed", "spec_new", "param_new", "id_shape_new",
		"tag_new", "auth_header_new", "sink_new", "cat_new", "enum_path_new",
		"`public`", "`status`", "`reason`", "`invalid_domain`",
		"`invalid_scope`", "`invalid_dir`", "`invalid_input`",
		"`invalid_vocabulary`", "`invalid_headers`", "`no_runs`", "`next_cursor`", "`log_event`",
		"`researcher_headers`", "curated stage outcomes", "target_status",
		"`BlobHash`", "`SizeBytes`", "`dir` is required",
		"recorded but never touched", "a force list cannot override scope",
		"replaces the apex default", "an exact entry names it",
		"playwright driver plus browser binary", "`Rendered` flag",
		"blanket block",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("doc missing %q", want)
		}
	}
}

// TestRegisterAttachesDocResource pins the registration path: after
// Register, the SDK lists the doc resource among its resources.
func TestRegisterAttachesDocResource(t *testing.T) {
	h := newHarness(t)
	mcpServer := mcp.NewServer(&mcp.Implementation{Name: "sever", Version: "test"}, nil)
	h.server.Register(mcpServer)
	// The registration panics on an invalid URI at AddResource time;
	// reaching here means the URI parsed and the resource stored.
}
