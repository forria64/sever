package discovery

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"
)

// TestSourceTimeoutCancelsBlockedSource pins the per-source timeout
// contract: a source blocked past its budget gets its context
// cancelled without waiting on any other source's clock.
func TestSourceTimeoutCancelsBlockedSource(t *testing.T) {
	started := time.Now()
	_, _, err := runWithTimeout(context.Background(), 20*time.Millisecond,
		func(ctx context.Context) ([]string, int, error) {
			<-ctx.Done()
			return nil, 0, ctx.Err()
		})
	if err == nil {
		t.Fatal("expected the source context to hit its deadline")
	}
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("blocked source ran %v, per-source timeout did not apply", elapsed)
	}
}

// fakeResolver implements Resolver with scripted answers.
type fakeResolver struct {
	hosts map[string][]net.IPAddr
	cname map[string]string
	txt   map[string][]string
	ns    map[string][]*net.NS
	mx    map[string][]*net.MX
	soa   map[string]*SOARecord
	caa   map[string][]*CAARecord
}

func (f *fakeResolver) LookupHost(_ context.Context, name string) ([]net.IPAddr, error) {
	addrs, ok := f.hosts[name]
	if !ok {
		return nil, &ResolveError{Kind: ErrorNXDomain, Name: name}
	}
	return addrs, nil
}

func (f *fakeResolver) LookupCNAME(_ context.Context, name string) (string, error) {
	if target, ok := f.cname[name]; ok {
		return target, nil
	}
	return "", &ResolveError{Kind: ErrorNXDomain, Name: name}
}

func (f *fakeResolver) LookupTXT(_ context.Context, name string) ([]string, error) {
	if entries, ok := f.txt[name]; ok {
		return entries, nil
	}
	return nil, &ResolveError{Kind: ErrorNXDomain, Name: name}
}

func (f *fakeResolver) LookupNS(_ context.Context, name string) ([]*net.NS, error) {
	if servers, ok := f.ns[name]; ok {
		return servers, nil
	}
	return nil, &ResolveError{Kind: ErrorNXDomain, Name: name}
}

func (f *fakeResolver) LookupMX(_ context.Context, name string) ([]*net.MX, error) {
	if exchanges, ok := f.mx[name]; ok {
		return exchanges, nil
	}
	return nil, &ResolveError{Kind: ErrorNXDomain, Name: name}
}

func (f *fakeResolver) LookupSOA(_ context.Context, name string) (*SOARecord, error) {
	if soa, ok := f.soa[name]; ok {
		return soa, nil
	}
	return nil, &ResolveError{Kind: ErrorNXDomain, Name: name}
}

func (f *fakeResolver) LookupCAA(_ context.Context, name string) ([]*CAARecord, error) {
	if records, ok := f.caa[name]; ok {
		return records, nil
	}
	return nil, &ResolveError{Kind: ErrorNXDomain, Name: name}
}

func TestWildcardDetection(t *testing.T) {
	apex := "wild.example.com"
	// A catch-all resolver answers every name under the apex, which is
	// what a wildcard apex does to random labels.
	wild := &catchAllResolver{apex: apex}
	baseline, err := DetectWildcard(context.Background(), wild, apex)
	if err != nil {
		t.Fatalf("DetectWildcard: %v", err)
	}
	if !baseline.ApexWildcarded {
		t.Fatalf("wildcarded apex misreported: %+v", baseline)
	}
	if !baseline.DeepWildcarded {
		t.Fatalf("deep wildcard not detected: %+v", baseline)
	}

	clean := &fakeResolver{hosts: map[string][]net.IPAddr{
		"mail." + apex: {netIP("192.0.2.1")},
	}}
	baseline, err = DetectWildcard(context.Background(), clean, apex)
	if err != nil {
		t.Fatalf("DetectWildcard: %v", err)
	}
	if baseline.ApexWildcarded || baseline.DeepWildcarded {
		t.Fatalf("clean apex misreported: %+v", baseline)
	}
}

// catchAllResolver answers every name with one address, except when the
// name carries the fail marker.
type catchAllResolver struct {
	apex string
}

// flakyResolver answers every lookup with a transport timeout: a
// single flaky query is unknown, never wildcard evidence.
type flakyResolver struct{}

func (flakyResolver) LookupHost(_ context.Context, _ string) ([]net.IPAddr, error) {
	return nil, &ResolveError{Kind: ErrorTimeout, Name: "probed", Err: errFlaky}
}

func (flakyResolver) LookupCNAME(_ context.Context, _ string) (string, error) {
	return "", nil
}

func (flakyResolver) LookupTXT(_ context.Context, _ string) ([]string, error) {
	return nil, nil
}

func (flakyResolver) LookupNS(_ context.Context, _ string) ([]*net.NS, error) {
	return nil, nil
}

func (flakyResolver) LookupMX(_ context.Context, _ string) ([]*net.MX, error) {
	return nil, nil
}

func (flakyResolver) LookupSOA(_ context.Context, _ string) (*SOARecord, error) {
	return nil, nil
}

func (flakyResolver) LookupCAA(_ context.Context, _ string) ([]*CAARecord, error) {
	return nil, nil
}

var errFlaky = &ResolveError{Kind: ErrorTimeout, Name: "probed"}

// TestWildcardDetectionTimeoutIsNotEvidence pins the conservative rule:
// a resolver that fails every probe must not flag the apex wildcarded,
// which would suppress the whole permutation stage on one flaky path.
func TestWildcardDetectionTimeoutIsNotEvidence(t *testing.T) {
	baseline, err := DetectWildcard(context.Background(), flakyResolver{}, "example.com")
	if err != nil {
		t.Fatalf("DetectWildcard: %v", err)
	}
	if baseline.ApexWildcarded || baseline.DeepWildcarded {
		t.Fatalf("transport failure must not read as wildcard: %+v", baseline)
	}
}

// TestValidHostnameLowercases pins the normalization rule: scraped
// candidates like WWW.Example.COM validate instead of dropping, and the
// merge layer stores them lowercase. Removing the lowercase in
// validHostname turns this test red.
func TestValidHostnameLowercases(t *testing.T) {
	if !validHostname("WWW.Example.COM") {
		t.Fatal("mixed-case hostnames must validate, not drop")
	}
	if validHostname("WWW. Example.com") {
		t.Fatal("spaces must not validate")
	}
}

func (c *catchAllResolver) LookupHost(_ context.Context, name string) ([]net.IPAddr, error) {
	return []net.IPAddr{netIP("192.0.2.1")}, nil
}

func (c *catchAllResolver) LookupCNAME(_ context.Context, name string) (string, error) {
	return "", nil
}

func (c *catchAllResolver) LookupTXT(_ context.Context, name string) ([]string, error) {
	return nil, &ResolveError{Kind: ErrorNXDomain, Name: name}
}

func (c *catchAllResolver) LookupNS(_ context.Context, name string) ([]*net.NS, error) {
	return nil, &ResolveError{Kind: ErrorNXDomain, Name: name}
}

func (c *catchAllResolver) LookupMX(_ context.Context, name string) ([]*net.MX, error) {
	return nil, &ResolveError{Kind: ErrorNXDomain, Name: name}
}

func (c *catchAllResolver) LookupSOA(_ context.Context, name string) (*SOARecord, error) {
	return nil, &ResolveError{Kind: ErrorNXDomain, Name: name}
}

func (c *catchAllResolver) LookupCAA(_ context.Context, name string) ([]*CAARecord, error) {
	return nil, &ResolveError{Kind: ErrorNXDomain, Name: name}
}

func TestSweepTargetCollectsRecords(t *testing.T) {
	apex := "example.com"
	resolver := &fakeResolver{
		hosts: map[string][]net.IPAddr{
			apex: {netIP("192.0.2.1"), netIP("2001:db8::1")},
		},
		cname: map[string]string{
			apex:           "docs." + apex,
			"docs." + apex: "example.github.io",
		},
		txt: map[string][]string{
			apex:             {"v=spf1 -all"},
			"_dmarc." + apex: {"v=dmarc1; p=reject"},
		},
		ns: map[string][]*net.NS{
			apex: {{Host: "ns1." + apex + "."}},
		},
		mx: map[string][]*net.MX{
			apex: {{Host: "mail." + apex + ".", Pref: 10}},
		},
		caa: map[string][]*CAARecord{
			apex: {{Tag: "issue", Value: "letsencrypt.org"}},
		},
		soa: map[string]*SOARecord{
			apex: {Ns: "ns1." + apex + "."},
		},
	}
	records, err := SweepTarget(context.Background(), resolver, apex)
	if err != nil {
		t.Fatalf("SweepTarget: %v", err)
	}
	kinds := map[string]bool{}
	for _, record := range records {
		kinds[record.RType] = true
	}
	for _, want := range []string{"A", "AAAA", "CNAME", "NS", "MX", "SOA", "CAA", "TXT"} {
		if !kinds[want] {
			t.Fatalf("missing record type %s in %v", want, kinds)
		}
	}
	var dmarc bool
	for _, record := range records {
		if record.Owner == "_dmarc."+apex && record.RType == "TXT" {
			dmarc = true
		}
	}
	if !dmarc {
		t.Fatal("_dmarc TXT not swept")
	}
}

func TestSweepTargetToleratesNXDomain(t *testing.T) {
	apex := "example.com"
	resolver := &fakeResolver{
		hosts: map[string][]net.IPAddr{apex: {netIP("192.0.2.1")}},
	}
	records, err := SweepTarget(context.Background(), resolver, apex)
	if err != nil {
		t.Fatalf("SweepTarget must tolerate NXDOMAIN: %v", err)
	}
	if len(records) != 1 {
		t.Fatalf("unexpected record count: %d", len(records))
	}
}

func TestSweepTargetSurfacesServerFailure(t *testing.T) {
	apex := "example.com"
	resolver := &failingResolver{name: apex}
	_, err := SweepTarget(context.Background(), resolver, apex)
	if err == nil {
		t.Fatal("SERVFAIL must surface as an error")
	}
}

// TestSweepHadMXErrorClassifiesJoinedSweepErrors pins the structured MX
// failure check: joined sweep errors report MX failures without error
// text inspection, while non-MX and unrelated errors stay false.
func TestSweepHadMXErrorClassifiesJoinedSweepErrors(t *testing.T) {
	mxErr := &SweepError{Owner: "example.com", RType: "MX", Err: errors.New("mx failed")}
	nsErr := &SweepError{Owner: "example.com", RType: "NS", Err: errors.New("ns failed")}
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{"nil", nil, false},
		{"unrelated", errors.New("boom"), false},
		{"mx only", mxErr, true},
		{"joined mx", joinErrors([]error{nsErr, mxErr}), true},
		{"wrapped joined mx", fmt.Errorf("outer: %w", joinErrors([]error{nsErr, mxErr})), true},
		{"joined non-mx", joinErrors([]error{nsErr, &SweepError{
			Owner: "example.com", RType: "TXT", Err: errors.New("txt failed"),
		}}), false},
	}
	for _, test := range tests {
		if got := SweepHadMXError(test.err); got != test.want {
			t.Fatalf("%s: SweepHadMXError = %v, want %v", test.name, got, test.want)
		}
	}
}

type failingResolver struct {
	name string
}

func (f *failingResolver) LookupHost(_ context.Context, name string) ([]net.IPAddr, error) {
	return nil, &ResolveError{Kind: ErrorServerFailure, Name: name}
}

func (f *failingResolver) LookupCNAME(_ context.Context, name string) (string, error) {
	return "", &ResolveError{Kind: ErrorServerFailure, Name: name}
}

func (f *failingResolver) LookupTXT(_ context.Context, name string) ([]string, error) {
	return nil, &ResolveError{Kind: ErrorServerFailure, Name: name}
}

func (f *failingResolver) LookupNS(_ context.Context, name string) ([]*net.NS, error) {
	return nil, &ResolveError{Kind: ErrorServerFailure, Name: name}
}

func (f *failingResolver) LookupMX(_ context.Context, name string) ([]*net.MX, error) {
	return nil, &ResolveError{Kind: ErrorServerFailure, Name: name}
}

func (f *failingResolver) LookupSOA(_ context.Context, name string) (*SOARecord, error) {
	return nil, &ResolveError{Kind: ErrorServerFailure, Name: name}
}

func (f *failingResolver) LookupCAA(_ context.Context, name string) ([]*CAARecord, error) {
	return nil, &ResolveError{Kind: ErrorServerFailure, Name: name}
}

func TestGenerateCandidates(t *testing.T) {
	candidates := GenerateCandidates([]string{"dev.api.example.com", "payan-api.example.com"}, "example.com")
	seen := map[string]string{}
	for _, candidate := range candidates {
		if _, dup := seen[candidate.Hostname]; dup {
			t.Fatalf("duplicate candidate: %s", candidate.Hostname)
		}
		seen[candidate.Hostname] = candidate.Source
	}
	// Bare label candidates exist.
	if _, ok := seen["api.example.com"]; !ok {
		t.Fatal("bare permutation label missing")
	}
	// Wordlist candidates exist.
	if _, ok := seen["jenkins.example.com"]; !ok {
		t.Fatal("wordlist candidate missing")
	}
	// Permutation over discovered parts exists.
	if _, ok := seen["apidev.example.com"]; !ok {
		t.Fatal("prefix concatenation missing")
	}
	if _, ok := seen["api-old.example.com"]; !ok {
		t.Fatal("suffix concatenation missing")
	}
	if _, ok := seen["payan.example.com"]; !ok {
		t.Fatal("discovered token candidate missing")
	}
}

func TestGenerateCandidatesSkipsApexAndInvalidTokens(t *testing.T) {
	candidates := GenerateCandidates(
		[]string{"example.com", "dev_x.example.com", "ok.example.com"}, "example.com")
	for _, candidate := range candidates {
		if !validHostname(candidate.Hostname) {
			t.Fatalf("candidate %q is not a valid hostname", candidate.Hostname)
		}
		if candidate.Hostname == "example.example.com" || candidate.Hostname == "com.example.com" {
			t.Fatalf("apex contributed a token candidate: %s", candidate.Hostname)
		}
		if strings.Contains(candidate.Hostname, "_") {
			t.Fatalf("underscore token passed validation: %s", candidate.Hostname)
		}
	}
}

func TestResolveCandidatesReportsSkippedCandidates(t *testing.T) {
	candidates := []Candidate{
		{Hostname: "a.example.com"},
		{Hostname: "b.example.com"},
		{Hostname: "c.example.com"},
		{Hostname: "d.example.com"},
		{Hostname: "e.example.com"},
	}
	resolver := &fakeResolver{}
	report := ResolveCandidates(context.Background(), resolver, candidates,
		NewQueryBudget(2), nil, "example.com", 2)
	if report.QueriesSpent != 2 {
		t.Fatalf("queries spent = %d, want 2", report.QueriesSpent)
	}
	if report.Skipped != 3 {
		t.Fatalf("skipped = %d, want 3", report.Skipped)
	}
}

func TestQueryBudget(t *testing.T) {
	budget := NewQueryBudget(3)
	for i := 0; i < 3; i++ {
		if !budget.Spend() {
			t.Fatalf("budget spent early at call %d", i+1)
		}
	}
	if budget.Spend() {
		t.Fatal("budget overspent")
	}
	if budget.Limit() != 3 || budget.Remaining() != 0 {
		t.Fatalf("budget accounting wrong: limit %d remaining %d", budget.Limit(), budget.Remaining())
	}
}

func TestSPFWalkUnderCap(t *testing.T) {
	apex := "example.com"
	resolver := &fakeResolver{txt: map[string][]string{
		apex:           {"v=spf1 include:_spf." + apex + " -all"},
		"_spf." + apex: {"v=spf1 -all"},
	}}
	result, err := RunMail(context.Background(), resolver, apex)
	if err != nil {
		t.Fatalf("RunMail: %v", err)
	}
	var record string
	for _, r := range result.Records {
		if r.Protocol == "spf" && r.Key == "record" {
			record = r.Value
		}
	}
	if record == "" {
		t.Fatal("SPF record missing")
	}
	if !strings.Contains(record, "include:_spf."+apex) || !strings.HasSuffix(record, "-all") {
		t.Fatalf("SPF walk incomplete: %q", record)
	}
}

func TestSPFCapExceeded(t *testing.T) {
	apex := "example.com"
	// Chain 12 includes to blow the 10-lookup cap.
	txt := map[string][]string{apex: {"v=spf1 include:loop." + apex + " -all"}}
	txt["loop."+apex] = []string{"v=spf1 include:loop." + apex + " -all"}
	resolver := &fakeResolver{txt: txt}
	result, err := RunMail(context.Background(), resolver, apex)
	if err != nil {
		t.Fatalf("RunMail: %v", err)
	}
	found := false
	for _, f := range result.Findings {
		if strings.Contains(f.Detail, "10-lookup cap") {
			found = true
		}
	}
	if !found {
		t.Fatalf("cap exceeded not reported: %+v", result.Findings)
	}
}

func TestDMARCOrgDomainWalkUp(t *testing.T) {
	sub := "sub.example.com"
	txt := map[string][]string{
		"_dmarc.example.com": {"v=dmarc1; p=none"},
	}
	resolver := &fakeResolver{txt: txt}
	result, err := RunMail(context.Background(), resolver, sub)
	if err != nil {
		t.Fatalf("RunMail: %v", err)
	}
	var policy string
	for _, r := range result.Records {
		if r.Protocol == "dmarc" && r.Key == "record" {
			policy = r.Value
		}
	}
	if !strings.Contains(policy, "p=none") {
		t.Fatalf("org-domain DMARC not found: %q", policy)
	}
	warned := false
	for _, f := range result.Findings {
		if f.Protocol == "dmarc" && strings.Contains(f.Detail, "p=none") {
			warned = true
		}
	}
	if !warned {
		t.Fatal("p=none must warn")
	}
}

func TestSpoofabilityVerdict(t *testing.T) {
	unprotected := &fakeResolver{txt: map[string][]string{}}
	result, err := RunMail(context.Background(), unprotected, "example.com")
	if err != nil {
		t.Fatalf("RunMail: %v", err)
	}
	if !result.Spoofable {
		t.Fatal("no SPF must be spoofable")
	}
	protected := &fakeResolver{txt: map[string][]string{
		"example.com":        {"v=spf1 -all"},
		"_dmarc.example.com": {"v=dmarc1; p=reject"},
	}}
	result, err = RunMail(context.Background(), protected, "example.com")
	if err != nil {
		t.Fatalf("RunMail: %v", err)
	}
	if result.Spoofable {
		t.Fatal("strict SPF must not be spoofable")
	}
}

func TestWithinTargetScope(t *testing.T) {
	cases := []struct {
		hostname string
		target   string
		want     bool
	}{
		{"example.com", "example.com", true},
		{"a.example.com", "example.com", true},
		{"notaexample.com", "example.com", false},
		{"example.com.evil.io", "example.com", false},
	}
	for _, tc := range cases {
		if got := withinTargetScope(tc.hostname, tc.target); got != tc.want {
			t.Fatalf("withinTargetScope(%s, %s) = %v", tc.hostname, tc.target, got)
		}
	}
}

func TestMergeEnumResultsScopesToTarget(t *testing.T) {
	results := []EnumResult{
		{Source: "crt.sh", Hostnames: []string{
			"www.example.com", "example.com", "example.com.evil.io", "other.org",
		}, IssuanceCount: 2},
		{Source: "otx", Hostnames: []string{"www.example.com"}},
	}
	merged, _ := mergeEnumResults(results, "example.com", 100)
	if len(merged) != 2 {
		t.Fatalf("merge scope wrong: %+v", merged)
	}
	if len(merged[0].Sources) != 2 {
		t.Fatalf("sources not merged: %+v", merged[0])
	}
	if merged[0].IssuanceCount == 0 {
		t.Fatal("cert source issuance count lost")
	}
}

func TestIsCertSource(t *testing.T) {
	if !IsCertSource("crt.sh") || IsCertSource("otx") {
		t.Fatal("cert source set wrong")
	}
}

func TestSourceStatsCountInScopeContributions(t *testing.T) {
	results := []EnumResult{
		{Source: "crt.sh", Hostnames: []string{
			"www.example.com", "example.com.evil.io",
		}},
		{Source: "otx", Hostnames: nil},
		{Source: "anubis", Hostnames: []string{"www.example.com"}, Error: "rate limited"},
	}
	merged, _ := mergeEnumResults(results, "example.com", 100)
	stats := sourceStats(results, merged)
	if len(stats) != 3 {
		t.Fatalf("stats count wrong: %+v", stats)
	}
	bySource := map[string]SourceStat{}
	for _, stat := range stats {
		bySource[stat.Source] = stat
	}
	if got := bySource["crt.sh"]; got.Count != 1 {
		t.Fatalf("crt.sh count %d, want 1 (out-of-scope name excluded): %+v", got.Count, got)
	}
	if got := bySource["otx"]; got.Count != 0 || got.Error != "" {
		t.Fatalf("otx stat wrong: %+v", got)
	}
	if got := bySource["anubis"]; got.Count != 1 || got.Error != "rate limited" {
		t.Fatalf("anubis stat wrong: %+v", got)
	}
}

func netIP(addr string) net.IPAddr {
	return net.IPAddr{IP: net.ParseIP(addr)}
}
