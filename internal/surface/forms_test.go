package surface

import "testing"

// TestCrossHostRedirectTargetExtraction pins the live-target case:
// redirect intel (docs. -> docs.google.com) must be recoverable from
// the recorded error string without re-fetching.
func TestCrossHostRedirectTargetExtraction(t *testing.T) {
	errText := "fetching https://docs.example.org/: cross-host redirect: " +
		"docs.example.org -> docs.google.com"
	target, ok := CrossHostRedirectTarget(errText)
	if !ok {
		t.Fatal("cross-host redirect error must yield a target")
	}
	if target != "docs.google.com" {
		t.Fatalf("target: got %q want docs.google.com", target)
	}
}

// TestCrossHostRedirectTargetRejectsOtherErrors pins that transport
// failures and non-redirect errors never produce a target.
func TestCrossHostRedirectTargetRejectsOtherErrors(t *testing.T) {
	for _, errText := range []string{
		"fetching https://hu.example.org/: dial tcp: lookup hu.example.org: no such host",
		"",
		"fetching https://x.example.com/: timeout after 15s",
		"cross-host redirect without target text",
	} {
		if _, ok := CrossHostRedirectTarget(errText); ok {
			t.Fatalf("non-redirect error %q must not yield a target", errText)
		}
	}
}

// TestDocPathAttributionShape pins that probe docs carry the doc's own
// host when present (attribution follows the resource, never the
// containing page). The crawler-side wiring is covered by
// TestProbeDocPathsAttributesOffApexDoc in docprobe_test.go through
// the crawl seam.
func TestDocTypeFromContentType(t *testing.T) {
	cases := map[string]string{
		"application/pdf": "pdf",
		"application/zip": "archive",
		"text/csv":        "data",
		"text/plain":      "text",
		"image/png":       "",
		"":                "",
	}
	for contentType, want := range cases {
		got := DocTypeFromContentType(contentType)
		if got != want {
			t.Fatalf("%q: got %q want %q", contentType, got, want)
		}
	}
}

// TestExtractFormLeads pins the client-rendered form reconstruction:
// a submit handler plus field-shaped names in a bundle yields one lead
// with the API action; bundles without submit handlers yield nothing.
func TestExtractFormLeads(t *testing.T) {
	bundle := []byte(`function LoginForm(){return onSubmit(e=>{e.preventDefault();` +
		`fetch("/api/auth/login",{method:"POST",body:JSON.stringify({name:"username",name:"password"})})})}`)
	leads := ExtractFormLeads(bundle, 25)
	if len(leads) != 1 {
		t.Fatalf("leads = %+v, want one", leads)
	}
	if leads[0].Action != "/api/auth/login" {
		t.Fatalf("action: got %q want /api/auth/login", leads[0].Action)
	}
	if len(leads[0].Fields) == 0 {
		t.Fatal("fields must not be empty")
	}

	noHandler := []byte(`const config={name:"username",name:"password"};`)
	if leads := ExtractFormLeads(noHandler, 25); len(leads) != 0 {
		t.Fatalf("no submit handler must yield nothing, got %+v", leads)
	}
}
