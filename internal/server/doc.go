package server

import (
	"context"
	_ "embed"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// docResourceURI is the one resource this server exposes. The scheme
// is custom; the MCP spec requires an absolute URI and permits custom
// schemes, and the SDK validates the URI at registration.
const docResourceURI = "doc://sever/usage"

//go:embed doc.md
var usageDoc string

// readDoc serves the embedded usage doctrine. It is pure: no fetches,
// no store access, no locks.
func (s *Server) readDoc(_ context.Context, _ *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
	return &mcp.ReadResourceResult{
		Contents: []*mcp.ResourceContents{{
			URI:      docResourceURI,
			MIMEType: "text/markdown",
			Text:     usageDoc,
		}},
	}, nil
}
