package store

import (
	"context"
	"testing"
	"time"
)

func TestEvidenceTablesUpsertAndList(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	if err := db.UpsertSpec(ctx, Spec{
		Hostname: "api.example.com", URL: "https://api.example.com/openapi.json",
		Kind: "openapi", Format: "json", SpecVersion: "3.0.3", APIVersion: "1.0",
		StatusCode: 200, Title: "Example", RouteCount: 1, ServerCount: 1,
	}, 1); err != nil {
		t.Fatal(err)
	}
	if err := db.UpsertSpecRoute(ctx, SpecRoute{
		SpecURL: "https://api.example.com/openapi.json", Route: "/v1/orders",
		Method: "GET", Params: "limit:query:integer", Auth: "bearer",
	}, 1); err != nil {
		t.Fatal(err)
	}
	if err := db.UpsertParam(ctx, PageParam{
		Name: "redirect", Location: "query", Hostname: "api.example.com",
		SourceURL: "https://api.example.com/",
	}, 1); err != nil {
		t.Fatal(err)
	}
	if err := db.UpsertIDShape(ctx, PageIDShape{
		Shape: "uuidv7", Prefix: "018f0f6c", Hostname: "api.example.com",
		SourceURL: "https://api.example.com/",
	}, 1); err != nil {
		t.Fatal(err)
	}
	if err := db.UpsertHostTag(ctx, HostTagRow{
		Hostname: "api.example.com", Tag: "api", Source: "hostname",
	}, 1); err != nil {
		t.Fatal(err)
	}
	if err := db.UpsertAuthHeader(ctx, AuthHeaderRow{
		Name: "x-auth", BundleURL: "https://api.example.com/app.js", Hostname: "api.example.com",
	}, 1); err != nil {
		t.Fatal(err)
	}
	if err := db.UpsertPageHeader(ctx, PageHeader{
		URL: "https://api.example.com/", Hostname: "api.example.com",
		Name: "content-security-policy", Value: "default-src 'self'",
	}, 1); err != nil {
		t.Fatal(err)
	}
	if err := db.UpsertPageCookie(ctx, PageCookie{
		URL: "https://api.example.com/", Hostname: "api.example.com", Name: "sid",
		HTTPOnly: true, Secure: true, SameSite: "Lax", Path: "/", Domain: "",
	}, 1); err != nil {
		t.Fatal(err)
	}
	if err := db.UpsertPageCookie(ctx, PageCookie{
		URL: "https://api.example.com/", Hostname: "api.example.com", Name: "sid",
		HTTPOnly: true, Secure: true, SameSite: "Strict", Path: "/admin", Domain: "",
	}, 1); err != nil {
		t.Fatal(err)
	}
	if specs, err := db.ListSpecs(ctx, "api", 10); err != nil || len(specs) != 1 {
		t.Fatalf("specs=%+v err=%v", specs, err)
	}
	if routes, err := db.ListSpecRoutes(ctx, "orders", 10); err != nil || len(routes) != 1 {
		t.Fatalf("routes=%+v err=%v", routes, err)
	}
	if params, err := db.ListParams(ctx, "redirect", 10); err != nil || len(params) != 1 {
		t.Fatalf("params=%+v err=%v", params, err)
	}
	if shapes, err := db.ListIDShapes(ctx, "uuidv7", 10); err != nil || len(shapes) != 1 {
		t.Fatalf("shapes=%+v err=%v", shapes, err)
	}
	if tags, err := db.ListHostTags(ctx, "api", 10); err != nil || len(tags) != 1 {
		t.Fatalf("tags=%+v err=%v", tags, err)
	}
	if headers, err := db.ListPageHeaders(ctx, "content-security", 10); err != nil || len(headers) != 1 {
		t.Fatalf("headers=%+v err=%v", headers, err)
	}
	if cookies, err := db.ListPageCookies(ctx, "sid", 10); err != nil || len(cookies) != 2 {
		t.Fatalf("cookies=%+v err=%v, want both same-name paths", cookies, err)
	}
	if auths, err := db.ListAuthHeaders(ctx, "x-auth", 10); err != nil || len(auths) != 1 {
		t.Fatalf("auth=%+v err=%v", auths, err)
	}
	// Field round-trips: the list readers must rehydrate every stored
	// column, not just row counts.
	specs, err := db.ListSpecs(ctx, "openapi", 10)
	if err != nil || len(specs) != 1 {
		t.Fatalf("specs=%+v err=%v", specs, err)
	}
	if specs[0].SpecVersion != "3.0.3" || specs[0].APIVersion != "1.0" ||
		specs[0].RouteCount != 1 || specs[0].ServerCount != 1 {
		t.Fatalf("spec round-trip wrong: %+v", specs[0])
	}
	cookies, err := db.ListPageCookies(ctx, "sid", 10)
	if err != nil || len(cookies) != 2 {
		t.Fatalf("cookies=%+v err=%v", cookies, err)
	}
	for _, cookie := range cookies {
		if !cookie.HTTPOnly || !cookie.Secure || cookie.SameSite == "" {
			t.Fatalf("cookie flags lost: %+v", cookie)
		}
	}
	// The LIKE-wildcard contract: % and _ match literally, so a query
	// of percent signs returns zero rows, never everything.
	for name, list := range map[string]func(string, int) (int, error){
		"specs": func(q string, l int) (int, error) {
			rows, err := db.ListSpecs(ctx, q, l)
			return len(rows), err
		},
		"params": func(q string, l int) (int, error) {
			rows, err := db.ListParams(ctx, q, l)
			return len(rows), err
		},
		"headers": func(q string, l int) (int, error) {
			rows, err := db.ListPageHeaders(ctx, q, l)
			return len(rows), err
		},
	} {
		count, err := list("%", 10)
		if err != nil || count != 0 {
			t.Fatalf("%s percent query = %d rows err=%v, want 0", name, count, err)
		}
	}
}

func TestEvidenceDeltaPreservesFirstRunID(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	spec := Spec{Hostname: "api.example.com", URL: "https://api.example.com/openapi.json", Kind: "openapi"}
	if err := db.UpsertSpec(ctx, spec, 1); err != nil {
		t.Fatal(err)
	}
	spec.Title = "changed"
	if err := db.UpsertSpec(ctx, spec, 2); err != nil {
		t.Fatal(err)
	}
	rows, err := db.ListDelta(ctx, 2, "spec_new", "", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 0 {
		t.Fatalf("re-upsert reported as new in run 2: %+v", rows)
	}
	rows, err = db.ListDelta(ctx, 1, "spec_new", "", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 {
		t.Fatalf("run 1 delta = %+v, want one spec_new", rows)
	}
}

func TestResolutionAndDerivedQueries(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	now := time.Now()
	if err := db.UpsertSubdomain(ctx, "api-staging.example.com", []string{"scope-seed"}, now, 1); err != nil {
		t.Fatal(err)
	}
	if err := db.SetSubdomainResolution(ctx, "api-staging.example.com", "nxdomain"); err != nil {
		t.Fatal(err)
	}
	rows, err := db.ListResolution(ctx, "nxdomain", 10)
	if err != nil || len(rows) != 1 || rows[0].Status != "nxdomain" {
		t.Fatalf("resolution rows=%+v err=%v", rows, err)
	}
	if err := db.UpsertEndpoint(ctx, "/api/v2/users", "https://api.example.com/app.js", true, 1); err != nil {
		t.Fatal(err)
	}
	if err := db.UpsertRoute(ctx, "/v3/orders", ":id", "https://api.example.com/app.js", "react-router"); err != nil {
		t.Fatal(err)
	}
	versions, _, err := db.APIVersions(ctx, 100000)
	if err != nil || len(versions) == 0 {
		t.Fatalf("api versions=%+v err=%v", versions, err)
	}
	if err := db.UpsertParam(ctx, PageParam{
		Name: "q", Location: "query", Hostname: "api.example.com", SourceURL: "https://api.example.com/",
	}, 1); err != nil {
		t.Fatal(err)
	}
	if err := db.UpsertIDShape(ctx, PageIDShape{
		Shape: "uuidv7", Prefix: "018f0f6c", Hostname: "api.example.com",
		SourceURL: "https://api.example.com/",
	}, 1); err != nil {
		t.Fatal(err)
	}
	grammar, _, err := db.Grammar(ctx, "example.com", 100000)
	if err != nil {
		t.Fatal(err)
	}
	if len(grammar.HostTokens) == 0 || len(grammar.PathPrefixes) == 0 ||
		len(grammar.Params) == 0 || len(grammar.IDShapes) == 0 {
		t.Fatalf("grammar missing pieces: %+v", grammar)
	}
}
