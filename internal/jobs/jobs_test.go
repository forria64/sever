package jobs

import (
	"context"
	"errors"
	"net"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/forria64/sever/internal/config"
	"github.com/forria64/sever/internal/discovery"
	"github.com/forria64/sever/internal/fetch"
	"github.com/forria64/sever/internal/gate"
	"github.com/forria64/sever/internal/pulse"
	"github.com/forria64/sever/internal/signatures"
	"github.com/forria64/sever/internal/stagekit"
	"github.com/forria64/sever/internal/store"
)

func TestNormalizeDomain(t *testing.T) {
	cases := []struct {
		input   string
		want    string
		wantErr bool
	}{
		{"Example.COM", "example.com", false},
		{"example.com.", "example.com", false},
		{"sub.www.example.com", "example.com", false},
		{"www.EXAMPLE.com/path", "", true},
		{"", "", true},
		{"..", "", true},
		{"https://example.com", "", true},
	}
	for _, tc := range cases {
		got, err := NormalizeDomain(tc.input)
		if tc.wantErr {
			if err == nil {
				t.Fatalf("NormalizeDomain(%q) must fail", tc.input)
			}
			continue
		}
		if err != nil {
			t.Fatalf("NormalizeDomain(%q): %v", tc.input, err)
		}
		if string(got) != tc.want {
			t.Fatalf("NormalizeDomain(%q) = %q, want %q", tc.input, got, tc.want)
		}
	}
}

func TestSplitGateHosts(t *testing.T) {
	decisions := []gate.Decision{
		{Hostname: "shop.example.com", Class: gate.ClassCustomer, Action: gate.ActionFull},
		{Hostname: "docs.example.com", Class: gate.ClassPlatform, Action: gate.ActionFull},
		{Hostname: "edge.example.com", Class: gate.ClassProxy, Action: gate.ActionFull},
		{Hostname: "mystery.example.com", Class: gate.ClassUnknown, Action: gate.ActionNothing},
		{Hostname: "internal.example.com", Class: gate.ClassPrivate, Action: gate.ActionRecord},
		{Hostname: "wild.example.com", Class: gate.ClassCatchAll, Action: gate.ActionRecord},
	}
	full := stagekit.SplitGateHosts(decisions)
	if len(full) != 3 {
		t.Fatalf("split wrong: full %v", full)
	}
	if full[0] != "shop.example.com" || full[1] != "docs.example.com" || full[2] != "edge.example.com" {
		t.Fatalf("full set wrong: %v", full)
	}
}

// TestIsPrivateString pins the lane-C eligibility wiring: parse errors
// read as not-private (fail-closed, scan nothing), and documentation
// ranges stay attributable.
func TestIsPrivateString(t *testing.T) {
	if !isPrivateString("10.1.2.3") {
		t.Fatal("10.x must be private")
	}
	if isPrivateString("192.0.2.5") {
		t.Fatal("documentation range must not be private")
	}
}

// TestDropDormant pins the resumption rule: hostnames carrying
// the dormant marker never re-crawl, marker matching is
// case-insensitive, and an empty dormant map keeps the list untouched.
func TestDropDormant(t *testing.T) {
	hosts := []string{"shop.example.com", "hu.example.com"}
	kept := stagekit.DropDormant(hosts, map[string]bool{"hu.example.com": true})
	if len(kept) != 1 || kept[0] != "shop.example.com" {
		t.Fatalf("dormant host not dropped: %v", kept)
	}
	kept = stagekit.DropDormant(hosts, nil)
	if len(kept) != 2 {
		t.Fatalf("empty dormant map must keep all: %v", kept)
	}
}

// TestIsNXDomainErrorText pins the dormant classification of crawl
// fetch errors: DNS absence reads as dormant, transport failures do
// not.
func TestIsNXDomainErrorText(t *testing.T) {
	for _, text := range []string{
		"fetching https://hu.example.com/: dial tcp: lookup hu.example.com: no such host",
		"resolve name: kind 1: nxdomain",
	} {
		if !stagekit.IsNXDomainErrorText(text) {
			t.Fatalf("%q must classify as DNS absence", text)
		}
	}
	for _, text := range []string{
		"fetching https://x.example.com/: context deadline exceeded",
		"fetching https://x.example.com/: server misbehaving",
		"",
	} {
		if stagekit.IsNXDomainErrorText(text) {
			t.Fatalf("%q must not classify as DNS absence", text)
		}
	}
}

// TestResolutionStatusTypedNXDomain pins the ip-stage partition:
// typed ResolveError NXDOMAIN lands as nxdomain even though its Error
// text carries no "nxdomain" wording, while timeouts and empty answers
// stay errors and addresses resolve.
func TestResolutionStatusTypedNXDomain(t *testing.T) {
	addrs := []net.IPAddr{{IP: net.ParseIP("192.0.2.10")}}
	typedNX := &discovery.ResolveError{Kind: discovery.ErrorNXDomain, Name: "dead.example.com"}
	timeout := &discovery.ResolveError{Kind: discovery.ErrorTimeout, Name: "slow.example.com"}
	tests := []struct {
		name  string
		err   error
		addrs []net.IPAddr
		want  string
	}{
		{"typed nxdomain", typedNX, nil, "nxdomain"},
		{"text nxdomain fallback", errors.New("lookup dead.example.com: no such host"), nil, "nxdomain"},
		{"timeout", timeout, nil, "error"},
		{"empty answer", nil, nil, "error"},
		{"resolves", nil, addrs, "resolves"},
	}
	for _, test := range tests {
		if got := resolutionStatus(test.err, test.addrs); got != test.want {
			t.Fatalf("%s: status %q, want %q", test.name, got, test.want)
		}
	}
}

// TestMailFindingsCleanGate pins the replacement gate: a collection
// error, a partial lookup result, or a failed MX sweep keeps the
// previous findings and records, and only a clean collection replaces
// them.
func TestMailFindingsCleanGate(t *testing.T) {
	partial := discovery.MailResult{Partial: true}
	mxSweepErr := &discovery.SweepError{
		Owner: "example.com", RType: "MX", Err: errors.New("mx lookup failed"),
	}
	nsSweepErr := &discovery.SweepError{
		Owner: "example.com", RType: "NS", Err: errors.New("ns lookup failed"),
	}
	tests := []struct {
		name     string
		err      error
		result   discovery.MailResult
		sweepErr error
		want     bool
	}{
		{"clean", nil, discovery.MailResult{}, nil, true},
		{"collection error", errors.New("mta-sts failed"), discovery.MailResult{}, nil, false},
		{"partial lookup", nil, partial, nil, false},
		{"mx sweep error", nil, discovery.MailResult{}, mxSweepErr, false},
		{"non-mx sweep error", nil, discovery.MailResult{}, nsSweepErr, true},
	}
	for _, test := range tests {
		if got := mailFindingsClean(test.err, test.result, test.sweepErr); got != test.want {
			t.Fatalf("%s: mailFindingsClean = %v, want %v", test.name, got, test.want)
		}
	}
	if got := mailReplacementSkipReason(nil, partial, nil); got != "partial resolver lookups" {
		t.Fatalf("partial skip reason = %q", got)
	}
	got := mailReplacementSkipReason(nil, discovery.MailResult{}, mxSweepErr)
	if !strings.Contains(got, "MX DNS sweep failed") {
		t.Fatalf("MX skip reason = %q", got)
	}
	if got := mailReplacementSkipReason(nil, discovery.MailResult{}, nil); got != "" {
		t.Fatalf("clean collection skip reason = %q, want empty", got)
	}
}

// TestMailReplacementRecordsCarryMXProviders pins the current-state
// replacement payload: MX provider fingerprints ride the same slice as
// the collector records, so the replacement transaction evicts stale
// MX rows and reinserts the current providers atomically.
func TestMailReplacementRecordsCarryMXProviders(t *testing.T) {
	sets := &signatures.Sets{MailFingerprints: []signatures.MailFingerprint{{
		Name:    "example-mail",
		Pattern: regexp.MustCompile(`(?i)mail\.example\.net$`),
	}}}
	result := discovery.MailResult{Records: []discovery.MailRecord{{
		Protocol: "tlsrpt", Key: "present", Value: "true",
	}}}
	sweep := []discovery.SweepRecord{{RType: "MX", Value: "mx1.mail.example.net"}}
	records := mailReplacementRecords(result, sweep, sets)
	if len(records) != 2 {
		t.Fatalf("records = %+v, want collector record plus MX provider", records)
	}
	found := false
	for _, record := range records {
		if record.Protocol == "mx" && record.Key == "provider" &&
			record.Value == "example-mail" {
			found = true
		}
	}
	if !found {
		t.Fatalf("MX provider missing from replacement set: %+v", records)
	}
}

func TestDecisionOfHost(t *testing.T) {
	decisions := []gate.Decision{
		{Hostname: "Shop.Example.com", Class: gate.ClassCustomer, Action: gate.ActionFull},
	}
	decision, found := stagekit.DecisionOfHost("shop.example.com", decisions)
	if !found || decision.Class != gate.ClassCustomer || decision.Action != gate.ActionFull {
		t.Fatal("hostname match must be case-insensitive and carry the action")
	}
	if _, found = stagekit.DecisionOfHost("other.example.com", decisions); found {
		t.Fatal("unknown host must report not found")
	}
}

// TestPulseEligibleHost pins the host-pulse class matrix: unknown
// always qualifies, customer/proxy qualify only as crawl-failed
// resurrection, and the protected classes never qualify.
func TestPulseEligibleHost(t *testing.T) {
	cases := []struct {
		class       gate.Class
		crawlFailed bool
		want        bool
	}{
		{gate.ClassUnknown, false, true},
		{gate.ClassUnknown, true, true},
		{gate.ClassCustomer, false, false},
		{gate.ClassCustomer, true, true},
		{gate.ClassProxy, false, false},
		{gate.ClassProxy, true, true},
		{gate.ClassPlatform, false, false},
		{gate.ClassPlatform, true, false},
		{gate.ClassCatchAll, false, false},
		{gate.ClassCatchAll, true, false},
		{gate.ClassPrivate, false, false},
		{gate.ClassPrivate, true, false},
	}
	for _, tc := range cases {
		if got := pulse.EligibleHost(tc.class, tc.crawlFailed); got != tc.want {
			t.Fatalf("pulse.EligibleHost(%s, %v) = %v, want %v",
				tc.class, tc.crawlFailed, got, tc.want)
		}
	}
}

// nxdomainResolver embeds the no-op resolver and answers every host
// lookup with a typed NXDOMAIN: the takeover re-resolve reads DNS
// absence without touching the network.
type nxdomainResolver struct {
	catchAllResolver
}

func (nxdomainResolver) LookupHost(_ context.Context, name string) ([]net.IPAddr, error) {
	return nil, &discovery.ResolveError{Kind: discovery.ErrorNXDomain, Name: name}
}

// TestTakeoverSkipsOutOfScope pins the candidate filter: a host whose
// gate action is out_of_scope never becomes a takeover candidate, so
// the confirmation GET never touches it.
func TestTakeoverSkipsOutOfScope(t *testing.T) {
	cfg, err := config.LoadDefault()
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.New(filepath.Join(t.TempDir(), "targets"))
	if err != nil {
		t.Fatal(err)
	}
	configureTestLogLimits(t, st)
	db, err := st.Open(context.Background(), "example.com")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	ctx := context.Background()
	now := time.Now()
	runID, err := db.StartRun(ctx, now)
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"live.example.com", "out.example.com"} {
		if err := db.UpsertSubdomain(ctx, host, []string{"test"}, now, runID); err != nil {
			t.Fatal(err)
		}
		if err := db.UpsertDNS(ctx, host, "CNAME", "dangling.azurewebsites.net", 0, runID); err != nil {
			t.Fatal(err)
		}
	}
	decisions := []gate.Decision{
		{Hostname: "live.example.com", Class: gate.ClassCustomer, Action: gate.ActionFull},
		{Hostname: "out.example.com", Class: gate.ClassCustomer, Action: gate.ActionOutOfScope},
	}
	blackHole := fetch.New(fetch.Config{})
	blackHole.HTTP.Transport = failingRoundTripper{}
	r := &StageRunner{Deps: StageDeps{
		Config: cfg, Sigs: &signatures.Sets{}, Fetch: blackHole,
		Resolver: nxdomainResolver{},
	}}
	progress := Progress{Store: db, RunID: runID}
	if err := r.stageTakeover(ctx, db, runID, progress, decisions, "example.com"); err != nil {
		t.Fatal(err)
	}
	rows, err := db.ListTakeover(ctx, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].Hostname != "live.example.com" {
		t.Fatalf("takeover rows wrong: %+v", rows)
	}
	events, _, err := db.ListLogEvents(ctx, store.LogFilter{ServerRunID: &runID, Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, event := range events {
		if !strings.HasSuffix(event.Event, "takeover done") {
			continue
		}
		found = true
		if !strings.Contains(event.Detail, "1 candidates") {
			t.Fatalf("takeover summary detail = %q", event.Detail)
		}
	}
	if !found {
		t.Fatalf("missing takeover done summary in %+v", events)
	}
}
