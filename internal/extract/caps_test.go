package extract

import (
	"fmt"
	"regexp"
	"strings"
	"testing"

	"github.com/forria64/sever/internal/signatures"
)

func TestCountedExtractorsReportSkippedWork(t *testing.T) {
	body := []byte(`"/api/alpha" "/api/beta" "/api/gamma" ` +
		`node_modules/one/index.js node_modules/two/index.js ` +
		`"x-api-key" "x-auth-token" ` +
		`onSubmit(()=>{}); const fields={name:"username",name:"password",name:"email"}`)

	t.Run("endpoints", func(t *testing.T) {
		hits, skipped := ExtractEndpointsCounted(
			body, noiseSets(), 1, func(string) bool { return true })
		if len(hits) != 1 || skipped != 2 {
			t.Fatalf("hits=%d skipped=%d, want 1/2", len(hits), skipped)
		}
	})
	t.Run("secrets", func(t *testing.T) {
		body := []byte(`ghp_aaaaaaaaaaaaaaaaaaaaaaaa ghp_bbbbbbbbbbbbbbbbbbbbbbbb ghp_cccccccccccccccccccccccc`)
		hits, skipped := FindSecretsCounted(body, testSecretSets(), 1)
		if len(hits) != 1 || skipped != 2 {
			t.Fatalf("hits=%d skipped=%d, want 1/2", len(hits), skipped)
		}
	})
	t.Run("deps", func(t *testing.T) {
		hits, skipped := ExtractDepsCounted(body, 1)
		if len(hits) != 1 || skipped != 1 {
			t.Fatalf("hits=%d skipped=%d, want 1/1", len(hits), skipped)
		}
	})
	t.Run("routes", func(t *testing.T) {
		hits, skipped := ExtractRoutesCounted([]byte(`{"/a":1,"/b":2,"/c":3}`), nil, 1)
		if len(hits) != 1 || skipped != 2 {
			t.Fatalf("hits=%d skipped=%d, want 1/2", len(hits), skipped)
		}
	})
	t.Run("auth headers", func(t *testing.T) {
		authSets := &signatures.Sets{AuthHeaderHints: []signatures.AuthHeaderHint{{
			Name:    "custom",
			Pattern: regexp.MustCompile(`"(x-[a-z-]+)"`),
		}}}
		hits, skipped := ExtractAuthHeaderHintsCounted(body, authSets, 1)
		if len(hits) != 1 || skipped != 1 {
			t.Fatalf("hits=%d skipped=%d, want 1/1", len(hits), skipped)
		}
	})
	t.Run("forms", func(t *testing.T) {
		leads, skipped := ExtractFormLeadsCounted(body, 1)
		if len(leads) != 1 || skipped != 2 {
			t.Fatalf("leads=%d skipped=%d, want 1/2", len(leads), skipped)
		}
	})
	t.Run("asset versions", func(t *testing.T) {
		assetSets := &signatures.Sets{AssetPatterns: []signatures.AssetPattern{{
			Name:    "jquery",
			Product: "jquery",
			Pattern: regexp.MustCompile(`jquery-([0-9.]+)\.min\.js`),
		}}}
		hits, skipped := ExtractAssetVersionsCounted(
			[]byte(`jquery-3.6.0.min.js jquery-3.7.1.min.js`), assetSets, 1)
		if len(hits) != 1 || skipped != 1 {
			t.Fatalf("hits=%d skipped=%d, want 1/1", len(hits), skipped)
		}
	})
	t.Run("resources", func(t *testing.T) {
		hits, skipped := FindResourcesCounted(
			[]byte(`s3://one-bucket s3://two-bucket`), 1)
		if len(hits) != 1 || skipped != 1 {
			t.Fatalf("hits=%d skipped=%d, want 1/1", len(hits), skipped)
		}
	})
	t.Run("custom fields", func(t *testing.T) {
		sets := &signatures.Sets{CustomFields: []signatures.CustomField{{
			Name:    "generator",
			Pattern: regexp.MustCompile(`generator="([a-z]+)"`),
		}}}
		hits, skipped := FindCustomFieldsCounted(
			[]byte(`generator="alpha" generator="beta" generator="gamma"`), sets, 1, 10)
		if len(hits) != 1 || skipped != 2 {
			t.Fatalf("hits=%d skipped=%d, want 1/2", len(hits), skipped)
		}
	})
}

func TestCountedExtractorsDoNotCountShortResultsAsTruncated(t *testing.T) {
	if _, skipped := ExtractEndpointsCounted(
		[]byte(`"/api/alpha"`), noiseSets(), 10, func(string) bool { return true },
	); skipped != 0 {
		t.Fatalf("endpoints skipped = %d, want 0", skipped)
	}
	if _, skipped := ExtractRoutesCounted([]byte(`{"/a":1}`), nil, 10); skipped != 0 {
		t.Fatalf("routes skipped = %d, want 0", skipped)
	}
	formLeads, skipped := ExtractFormLeadsCounted([]byte(`onSubmit(()=>{}); {name:"username"}`), 10)
	if len(formLeads) != 1 || skipped != 0 {
		t.Fatalf("forms leads=%d skipped=%d, want 1/0", len(formLeads), skipped)
	}
	if _, skipped := ExtractAssetVersionsCounted(
		[]byte(`jquery-3.6.0.min.js`), &signatures.Sets{AssetPatterns: []signatures.AssetPattern{{
			Name: "jquery", Product: "jquery",
			Pattern: regexp.MustCompile(`jquery-([0-9.]+)\.min\.js`),
		}}}, 10); skipped != 0 {
		t.Fatalf("assets skipped = %d, want 0", skipped)
	}
}

func TestCountedExtractorsNonPositiveCapDisables(t *testing.T) {
	body := []byte(`"/api/alpha" "x-api-key" ghp_aaaaaaaaaaaaaaaaaaaaaaaa ` +
		`node_modules/one/index.js onSubmit(()=>{}); {name:"username"}`)
	sets := noiseSets()
	sets.AuthHeaderHints = []signatures.AuthHeaderHint{{
		Name: "custom", Pattern: regexp.MustCompile(`"(x-[a-z-]+)"`),
	}}
	sets.Secrets = testSecretSets().Secrets
	sets.CustomFields = []signatures.CustomField{{
		Name: "generator", Pattern: regexp.MustCompile(`name:"([a-z]+)"`),
	}}
	sets.AssetPatterns = []signatures.AssetPattern{{
		Name: "jquery", Product: "jquery",
		Pattern: regexp.MustCompile(`jquery-([0-9.]+)\.min\.js`),
	}}
	for _, cap := range []int{0, -1} {
		if hits, skipped := ExtractEndpointsCounted(
			body, sets, cap, func(string) bool { return true },
		); len(hits) != 0 || skipped != 0 {
			t.Fatalf("endpoints cap %d: hits=%d skipped=%d", cap, len(hits), skipped)
		}
		if names, skipped := ExtractAuthHeaderHintsCounted(body, sets, cap); len(names) != 0 || skipped != 0 {
			t.Fatalf("auth cap %d: names=%d skipped=%d", cap, len(names), skipped)
		}
		if deps, skipped := ExtractDepsCounted(body, cap); len(deps) != 0 || skipped != 0 {
			t.Fatalf("deps cap %d: deps=%d skipped=%d", cap, len(deps), skipped)
		}
		if routes, skipped := ExtractRoutesCounted([]byte(`{"/a":1}`), nil, cap); len(routes) != 0 || skipped != 0 {
			t.Fatalf("routes cap %d: routes=%d skipped=%d", cap, len(routes), skipped)
		}
		if leads, skipped := ExtractFormLeadsCounted(body, cap); len(leads) != 0 || skipped != 0 {
			t.Fatalf("forms cap %d: leads=%d skipped=%d", cap, len(leads), skipped)
		}
		if hits, skipped := FindSecretsCounted(body, sets, cap); len(hits) != 0 || skipped != 0 {
			t.Fatalf("secrets cap %d: hits=%d skipped=%d", cap, len(hits), skipped)
		}
		if hits, skipped := ExtractAssetVersionsCounted(body, sets, cap); len(hits) != 0 || skipped != 0 {
			t.Fatalf("assets cap %d: hits=%d skipped=%d", cap, len(hits), skipped)
		}
		if hits, skipped := FindCustomFieldsCounted(body, sets, cap, 10); len(hits) != 0 || skipped != 0 {
			t.Fatalf("custom fields cap %d: hits=%d skipped=%d", cap, len(hits), skipped)
		}
		if hits, skipped := FindCustomFieldsCounted(body, sets, 10, cap); len(hits) != 0 || skipped != 0 {
			t.Fatalf("custom field matches cap %d: hits=%d skipped=%d", cap, len(hits), skipped)
		}
		if hits, skipped := FindResourcesCounted([]byte(`s3://bucket`), cap); len(hits) != 0 || skipped != 0 {
			t.Fatalf("resources cap %d: hits=%d skipped=%d", cap, len(hits), skipped)
		}
	}
}

func TestFindSecretsCountedDeduplicatesBeforeSkipping(t *testing.T) {
	body := []byte(`ghp_aaaaaaaaaaaaaaaaaaaaaaaa ghp_aaaaaaaaaaaaaaaaaaaaaaaa ghp_bbbbbbbbbbbbbbbbbbbbbbbb`)
	hits, skipped := FindSecretsCounted(body, testSecretSets(), 1)
	if len(hits) != 1 || skipped != 1 {
		t.Fatalf("hits=%d skipped=%d, want duplicate not counted as skipped", len(hits), skipped)
	}
}

func TestCountedExtractorSkipWindowIsBounded(t *testing.T) {
	var builder strings.Builder
	for i := 0; i < countedSkipWindow+50; i++ {
		fmt.Fprintf(&builder, `"/api/route-%d" `, i)
	}
	hits, skipped := ExtractEndpointsCounted(
		[]byte(builder.String()), noiseSets(), 1, func(string) bool { return true })
	if len(hits) != 1 || skipped != countedSkipWindow {
		t.Fatalf("hits=%d skipped=%d, want 1/%d", len(hits), skipped, countedSkipWindow)
	}
}
