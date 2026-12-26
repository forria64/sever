package surface

import (
	"testing"

	"github.com/forria64/sever/internal/signatures"
)

func tagSets() *signatures.Sets {
	return &signatures.Sets{HostTags: []signatures.HostTag{
		{Name: "test", HostTokens: []string{"test"}},
		{Name: "staging", HostTokens: []string{"staging"}},
		{Name: "api", HostTokens: []string{"api"}, PathTokens: []string{"api"}},
		{Name: "admin", PathTokens: []string{"admin"}},
		{Name: "aws", CNAMESuffixes: []string{"cloudfront.net"}},
		{Name: "k8s", Ports: []int{6443}},
	}}
}

// TestShippedHostTagsIgnoreStaticMediaPath pins the upload-tag
// precision rule: a framework static media directory is not user
// upload surface, while real upload paths still tag the host.
func TestShippedHostTagsIgnoreStaticMediaPath(t *testing.T) {
	sets := loadTestSets(t)
	hits := DeriveHostTags("app.example.com", []string{"/_next/static/media/"}, nil, nil, sets)
	for _, hit := range hits {
		if hit.Tag == "upload" {
			t.Fatalf("static media path tagged upload: %+v", hits)
		}
	}
	hits = DeriveHostTags("app.example.com", []string{"/uploads/avatar.png"}, nil, nil, sets)
	found := false
	for _, hit := range hits {
		if hit.Tag == "upload" && hit.Source == "path" {
			found = true
		}
	}
	if !found {
		t.Fatalf("real upload path missed: %+v", hits)
	}
}

func TestDeriveHostTagsBoundaries(t *testing.T) {
	hits := DeriveHostTags("contest.example.com", nil, nil, nil, tagSets())
	if len(hits) != 0 {
		t.Fatalf("contest matched tokens: %+v", hits)
	}
	hits = DeriveHostTags("api-staging.example.com", []string{"/admin/users?x=1"}, nil, nil, tagSets())
	want := map[string]bool{"api": true, "staging": true, "admin": true}
	if len(hits) != len(want) {
		t.Fatalf("hits = %+v, want %v", hits, want)
	}
	for _, hit := range hits {
		if !want[hit.Tag] {
			t.Fatalf("unexpected tag %+v", hit)
		}
	}
	hits = DeriveHostTags("edge.example.com", nil,
		[]string{"d111111abcdef8.cloudfront.net"}, []int{6443}, tagSets())
	gotAWS, gotK8s := false, false
	for _, hit := range hits {
		if hit.Tag == "aws" && hit.Source == "cname" {
			gotAWS = true
		}
		if hit.Tag == "k8s" && hit.Source == "port" {
			gotK8s = true
		}
	}
	if !gotAWS || !gotK8s {
		t.Fatalf("cname/port tags missing: %+v", hits)
	}
}
