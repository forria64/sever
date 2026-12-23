package ip

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func TestDedupeIPs(t *testing.T) {
	got := DedupeIPs([]string{"192.0.2.1", "192.0.2.1", "::ffff:192.0.2.1", "2001:db8::1", "bogus"})
	if len(got) != 2 || got[0] != "192.0.2.1" || got[1] != "2001:db8::1" {
		t.Fatalf("dedupe wrong: %v", got)
	}
}

func TestIsPrivate(t *testing.T) {
	private := []string{"10.0.0.1", "192.168.0.1", "172.16.0.1", "127.0.0.1", "169.254.1.1"}
	for _, addr := range private {
		parsed := netip.MustParseAddr(addr)
		if !IsPrivate(parsed) {
			t.Fatalf("%s must be private", addr)
		}
	}
	public := netip.MustParseAddr("192.0.2.55")
	if IsPrivate(public) {
		t.Fatal("documentation ranges are attributed, not private-blocked")
	}
}

func TestParseCymru(t *testing.T) {
	asn, country, prefix, err := parseCymru("15169 | 74.125.0.0/16 | US | arin | 2000-03-30")
	if err != nil {
		t.Fatalf("parseCymru: %v", err)
	}
	if asn != 15169 || country != "US" || prefix != "74.125.0.0/16" {
		t.Fatalf("parse wrong: %d %q %q", asn, country, prefix)
	}
	_, _, _, err = parseCymru("garbage")
	if err == nil {
		t.Fatal("garbage must fail")
	}
}

func TestParseCymruASNName(t *testing.T) {
	const record = "13335 | US | arin | 2010-07-14 | CLOUDFLARENET - Cloudflare, Inc., US"
	name, err := parseCymruASNName(record)
	if err != nil {
		t.Fatalf("parseCymruASNName: %v", err)
	}
	if name != "CLOUDFLARENET - Cloudflare, Inc., US" {
		t.Fatalf("name = %q", name)
	}
	for _, bad := range []string{"garbage", "13335 | US | arin | 2010-07-14 | "} {
		if _, err := parseCymruASNName(bad); err == nil {
			t.Fatalf("parseCymruASNName(%q) must fail", bad)
		}
	}
}

func TestCloudflareRangesCached(t *testing.T) {
	ResetCloudflareCache()
	var hits int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		_ = json.NewEncoder(w).Encode(map[string]any{
			"result": map[string]any{
				"ipv4_cidrs": []string{"104.16.0.0/13"},
				"ipv6_cidrs": []string{},
			},
		})
	}))
	defer server.Close()

	attributor := &Attributor{HTTP: server.Client(), CloudflareAPI: server.URL}
	addr := netip.MustParseAddr("104.16.132.229")
	proxied, err := attributor.cloudflareProxied(context.Background(), addr)
	if err != nil {
		t.Fatalf("cloudflareProxied: %v", err)
	}
	if !proxied {
		t.Fatal("cloudflare IP not detected")
	}
	proxied, err = attributor.cloudflareProxied(context.Background(), netip.MustParseAddr("192.0.2.1"))
	if err != nil {
		t.Fatalf("second call: %v", err)
	}
	if proxied {
		t.Fatal("non-cloudflare IP matched")
	}
	if hits != 1 {
		t.Fatalf("cache not used: %d hits", hits)
	}
	ResetCloudflareCache()
}

func TestInternetDBPaceAndFourTwentyNine(t *testing.T) {
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls == 1 {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ports": []int{443},
			"cpes":  []string{"cpe:/a:example:example:1.0"},
			"tags":  []string{"tls"},
		})
	}))
	defer server.Close()

	client := &InternetDBClient{
		HTTP:    server.Client(),
		Backoff: time.Millisecond,
	}
	// Point the client at the test server by overriding the endpoint
	// through the URL rewrite: the real client hits internetdb.shodan.io,
	// so use a transport rewriter.
	client.HTTP.Transport = rewriterTransport{base: server.Client().Transport, target: server.URL}
	result, err := client.Lookup(context.Background(), netip.MustParseAddr("192.0.2.1"))
	if err != nil {
		t.Fatalf("Lookup: %v", err)
	}
	if len(result.Ports) != 1 || result.Ports[0] != "443" {
		t.Fatalf("ports wrong: %v", result.Ports)
	}
	if calls != 2 {
		t.Fatalf("429 retry rule wrong: %d calls", calls)
	}
}

func TestInternetDBDegradesAfterSecondRateLimit(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer server.Close()

	client := &InternetDBClient{
		HTTP:    server.Client(),
		Backoff: time.Millisecond,
	}
	client.HTTP.Transport = rewriterTransport{base: server.Client().Transport, target: server.URL}
	_, err := client.Lookup(context.Background(), netip.MustParseAddr("192.0.2.1"))
	if err == nil || !strings.Contains(err.Error(), "degraded") {
		t.Fatalf("second 429 must degrade loudly: %v", err)
	}
	degraded := client.Degraded()
	if len(degraded) != 1 || degraded[0] != "192.0.2.1" {
		t.Fatalf("unqueried list wrong: %v", degraded)
	}
}

type rewriterTransport struct {
	base   http.RoundTripper
	target string
}

func (t rewriterTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	req = req.Clone(req.Context())
	req.URL.Host = strings.TrimPrefix(t.target, "http://")
	req.URL.Scheme = "http"
	return t.base.RoundTrip(req)
}

func TestSweepPrefixesRespectsBudget(t *testing.T) {
	sweeper := &SweepPrefixes{
		Resolver: &fakePTR{},
		Budget:   5,
	}
	names, spent, coverage, err := sweeper.Run(context.Background(), []string{"192.0.2.0/24"})
	if err == nil {
		t.Fatal("budget exhaustion must surface")
	}
	if !strings.Contains(err.Error(), "coverage") {
		t.Fatalf("coverage not disclosed: %v", err)
	}
	if spent != 5 || coverage != 1.0 {
		t.Fatalf("budget accounting wrong: %d %.2f", spent, coverage)
	}
	if len(names) == 0 {
		t.Fatal("sweep produced no names")
	}
}

func TestSweepPrefixesHonorsDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		sweeper := &SweepPrefixes{
			Resolver: slowPTR{delay: time.Hour},
			Budget:   2000,
			Deadline: time.Second,
		}
		_, spent, _, err := sweeper.Run(context.Background(), []string{"192.0.2.0/24"})
		if err == nil || !strings.Contains(err.Error(), "wall clock cap") {
			t.Fatalf("deadline must surface as wall clock cap: %v", err)
		}
		if spent != 1 {
			t.Fatalf("deadline must stop after the first query: spent %d", spent)
		}
	})
}

func TestSweepPrefixesReportsProgressAtCadence(t *testing.T) {
	var calls []int
	sweeper := &SweepPrefixes{
		Resolver: &fakePTR{},
		Budget:   1000,
		Progress: func(spent int) { calls = append(calls, spent) },
	}
	_, spent, _, err := sweeper.Run(context.Background(), []string{
		"192.0.2.0/24", "192.0.3.0/24", "192.0.4.0/24", "192.0.5.0/24",
	})
	if err == nil || !strings.Contains(err.Error(), "budget exhausted") {
		t.Fatalf("budget exhaustion must surface: %v", err)
	}
	if spent != 1000 {
		t.Fatalf("budget accounting wrong: %d", spent)
	}
	if len(calls) != 2 || calls[0] != 500 || calls[1] != 1000 {
		t.Fatalf("progress cadence wrong: %v", calls)
	}
}

func TestSweepPrefixesReturnsParentCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	sweeper := &SweepPrefixes{Resolver: &fakePTR{}, Budget: 100}
	_, spent, coverage, err := sweeper.Run(ctx, []string{"192.0.2.0/24"})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("parent cancellation must surface: %v", err)
	}
	if spent != 0 || coverage != 0 {
		t.Fatalf("canceled sweep must record nothing: %d %.2f", spent, coverage)
	}
}

type slowPTR struct{ delay time.Duration }

func (s slowPTR) LookupAddr(_ context.Context, addr string) ([]string, error) {
	time.Sleep(s.delay)
	last := strings.Split(addr, ".")[3]
	return []string{fmt.Sprintf("host-%s.example.com.", last)}, nil
}

type fakePTR struct{}

func (f *fakePTR) LookupAddr(_ context.Context, addr string) ([]string, error) {
	last := strings.Split(addr, ".")[3]
	return []string{fmt.Sprintf("host-%s.example.com.", last)}, nil
}
