package discovery

import (
	"context"
	"fmt"
	"strings"
	"testing"
)

// mailResolver is a fakeResolver seeded with the TXT records of one
// mail posture scenario.
func mailResolver(txt map[string][]string) *fakeResolver {
	return &fakeResolver{txt: txt}
}

func findingForProtocol(result MailResult, protocol string) []MailFinding {
	var found []MailFinding
	for _, finding := range result.Findings {
		if finding.Protocol == protocol {
			found = append(found, finding)
		}
	}
	return found
}

func recordValueOf(result MailResult, protocol, key string) string {
	for _, record := range result.Records {
		if record.Protocol == protocol && record.Key == key {
			return record.Value
		}
	}
	return ""
}

// errorTXTResolver fails every TXT lookup with a transport error, not
// absence: a resolver outage, never evidence. It embeds fakeResolver
// for the protocols the test does not exercise.
type errorTXTResolver struct{ fakeResolver }

func (errorTXTResolver) LookupTXT(_ context.Context, _ string) ([]string, error) {
	return nil, fmt.Errorf("read udp: i/o timeout")
}

// TestMailVerdictTransportFailureIsNotEvidence pins the fail-soft rule:
// a resolver outage on the SPF lookup leaves Spoofable false and the
// verdict records "unknown", never the high "is spoofable" finding.
func TestMailVerdictTransportFailureIsNotEvidence(t *testing.T) {
	result, err := RunMail(context.Background(), &errorTXTResolver{}, "example.com")
	if err != nil {
		t.Fatalf("RunMail: %v", err)
	}
	if result.Spoofable {
		t.Fatal("transport failure must never flip Spoofable to true")
	}
	for _, finding := range result.Findings {
		if finding.Protocol == "verdict" && strings.Contains(finding.Detail, "spoofable") {
			t.Fatalf("verdict must not claim spoofability on an outage: %+v", finding)
		}
	}
}

// TestRunMailMarksPartialOnTransportFailure pins the partial flag: a
// resolver outage marks the result so the jobs layer keeps the
// previous findings, while an NXDOMAIN-only collection stays clean.
func TestRunMailMarksPartialOnTransportFailure(t *testing.T) {
	result, err := RunMail(context.Background(), &errorTXTResolver{}, "example.com")
	if err != nil {
		t.Fatalf("RunMail: %v", err)
	}
	if !result.Partial {
		t.Fatal("resolver outage must mark the mail collection partial")
	}
	clean, err := RunMail(context.Background(), mailResolver(map[string][]string{}), "example.com")
	if err != nil {
		t.Fatalf("RunMail clean: %v", err)
	}
	if clean.Partial {
		t.Fatal("absence-only collection must not be marked partial")
	}
}

// TestRunMailDMARCUppercaseVersion pins the live-target case: the live
// record reads v=DMARC1 and the matcher must not drop it for case.
func TestRunMailDMARCUppercaseVersion(t *testing.T) {
	resolver := mailResolver(map[string][]string{
		"_dmarc.example.com": {"v=DMARC1; p=reject; rua=mailto:dmarc@example.com"},
	})
	result, err := RunMail(context.Background(), resolver, "example.com")
	if err != nil {
		t.Fatalf("RunMail: %v", err)
	}
	if record := recordValueOf(result, "dmarc", "record"); record == "" {
		t.Fatalf("uppercase DMARC record not matched: %+v", result.Records)
	}
	for _, finding := range findingForProtocol(result, "dmarc") {
		if strings.Contains(finding.Detail, "no DMARC record") {
			t.Fatalf("present record reported missing: %+v", finding)
		}
	}
}

// TestRunMailSPFIncludeQualifierDoesNotDecide pins the live-target
// case: the top-level record ends in -all while an included record
// ends in ~all. The include's qualifier must not produce a spoofing
// finding or downgrade the verdict.
func TestRunMailSPFIncludeQualifierDoesNotDecide(t *testing.T) {
	resolver := mailResolver(map[string][]string{
		"example.com": {
			"v=spf1 +mx ip4:192.0.2.1 include:spf.example.net -all",
		},
		"spf.example.net":          {"v=spf1 include:spf.mailprovider.example ~all"},
		"spf.mailprovider.example": {"v=spf1 ip4:198.51.100.7 ~all"},
	})
	result, err := RunMail(context.Background(), resolver, "example.com")
	if err != nil {
		t.Fatalf("RunMail: %v", err)
	}
	if policy := recordValueOf(result, "spf", "policy"); policy != "strict" {
		t.Fatalf("policy = %q, want strict", policy)
	}
	for _, finding := range findingForProtocol(result, "spf") {
		if strings.Contains(finding.Detail, "spoofing is possible") {
			t.Fatalf("include qualifier produced a spoofing finding: %+v", finding)
		}
	}
	for _, finding := range findingForProtocol(result, "verdict") {
		if strings.Contains(finding.Detail, "is spoofable") {
			t.Fatalf("strict record judged spoofable: %+v", finding)
		}
	}
}

// TestRunMailSPFSoftAllDecides pins that a top-level ~all produces the
// medium finding and a spoofable verdict.
func TestRunMailSPFSoftAllDecides(t *testing.T) {
	resolver := mailResolver(map[string][]string{
		"example.com": {"v=spf1 +mx ~all"},
	})
	result, err := RunMail(context.Background(), resolver, "example.com")
	if err != nil {
		t.Fatalf("RunMail: %v", err)
	}
	soft := false
	for _, finding := range findingForProtocol(result, "spf") {
		if strings.Contains(finding.Detail, "soft all") {
			soft = true
		}
	}
	if !soft {
		t.Fatalf("top-level ~all produced no soft-all finding: %+v", result.Findings)
	}
	if !result.Spoofable {
		t.Fatalf("soft-all record judged not spoofable")
	}
}

// TestRunMailSPFPermissiveAllDecides pins that a top-level +all
// produces the high finding.
func TestRunMailSPFPermissiveAllDecides(t *testing.T) {
	resolver := mailResolver(map[string][]string{
		"example.com": {"v=spf1 +mx +all"},
	})
	result, err := RunMail(context.Background(), resolver, "example.com")
	if err != nil {
		t.Fatalf("RunMail: %v", err)
	}
	permissive := false
	for _, finding := range findingForProtocol(result, "spf") {
		if strings.Contains(finding.Detail, "permissive all") {
			permissive = true
		}
	}
	if !permissive {
		t.Fatalf("top-level +all produced no permissive finding: %+v", result.Findings)
	}
	if !result.Spoofable {
		t.Fatalf("permissive-all record judged not spoofable")
	}
}

// TestRunMailSPFStoredRecordStaysFlattened pins that the stored spf
// record keeps the include mechanisms inlined: the verdict fix changes
// evaluation only, never the inventory value.
func TestRunMailSPFStoredRecordStaysFlattened(t *testing.T) {
	resolver := mailResolver(map[string][]string{
		"example.com":     {"v=spf1 include:spf.example.net -all"},
		"spf.example.net": {"v=spf1 ip4:198.51.100.7 ~all"},
	})
	result, err := RunMail(context.Background(), resolver, "example.com")
	if err != nil {
		t.Fatalf("RunMail: %v", err)
	}
	stored := recordValueOf(result, "spf", "record")
	if !strings.Contains(stored, "include:spf.example.net") ||
		!strings.Contains(stored, "ip4:198.51.100.7") ||
		!strings.HasSuffix(stored, "-all") {
		t.Fatalf("stored record lost the flattened expansion: %q", stored)
	}
}

// TestRunMailSPFAddressMechanismsCountTowardCap pins the RFC 7208
// section 4.6.4 rule: a, mx, ptr, and exists mechanisms spend the same
// 10-lookup budget include and redirect spend. Deleting the counting
// branch in expandSPF turns this test red.
func TestRunMailSPFAddressMechanismsCountTowardCap(t *testing.T) {
	// Ten address mechanisms exhaust the budget before the include.
	txt := []string{"v=spf1"}
	for i := 0; i < 10; i++ {
		txt[0] += fmt.Sprintf(" a:host%d.example.com", i)
	}
	txt[0] += " include:spf.example.net -all"
	resolver := mailResolver(map[string][]string{
		"example.com":     txt,
		"spf.example.net": {"v=spf1 ~all"},
	})
	result, err := RunMail(context.Background(), resolver, "example.com")
	if err != nil {
		t.Fatalf("RunMail: %v", err)
	}
	var warned bool
	for _, finding := range result.Findings {
		if finding.Protocol == "spf" && strings.Contains(finding.Detail, "10-lookup cap exceeded") {
			warned = true
		}
	}
	if !warned {
		t.Fatalf("address mechanisms must count toward the lookup cap: %+v", result.Findings)
	}
}
