package discovery

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"
)

// swapEnumEndpoint routes one fetcher's hardcoded host at a test
// server through the http.Client transport: the client's Transport is
// replaced with a round tripper that rewrites the scheme and host.
// The originals restore at cleanup.
func swapEnumEndpoint(
	t *testing.T, client *http.Client, host string, serverURL string,
) *http.Client {
	t.Helper()
	transport := &enumEndpointTransport{base: http.DefaultTransport, host: host, target: serverURL}
	client.Transport = transport
	t.Cleanup(func() { client.Transport = http.DefaultTransport })
	return client
}

// enumEndpointTransport rewrites requests aimed at one hardcoded
// source host onto the test server URL, preserving path and query.
type enumEndpointTransport struct {
	base   http.RoundTripper
	host   string
	target string
}

func (e *enumEndpointTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Host == e.host {
		target, err := url.Parse(e.target)
		if err != nil {
			return nil, err
		}
		req.URL.Scheme = target.Scheme
		req.URL.Host = target.Host
	}
	return e.base.RoundTrip(req)
}

func TestFetchRobtexParsesDNSRows(t *testing.T) {
	var gotPath string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		_, _ = fmt.Fprint(w,
			`{"rrname":"www.example.com","rrtype":"A","time_first":1,"time_last":2,"count":3}`+"\n"+
				`{"rrname":"example.com","rrtype":"NS","time_first":1,"time_last":2,"count":3}`+"\n"+
				`{"rrname":"old.example.com","rrtype":"CNAME","time_first":1,"time_last":2,"count":3}`+"\n"+
				`{"rrname":"*.example.com","rrtype":"A","time_first":1,"time_last":2,"count":3}`+"\n"+
				"not json\n")
	}))
	defer server.Close()

	client := swapEnumEndpoint(t, &http.Client{Timeout: 5 * time.Second},
		"freeapi.robtex.com", server.URL)
	hostnames, count, err := fetchRobtex(context.Background(), client, "example.com")
	if err != nil {
		t.Fatalf("fetchRobtex: %v", err)
	}
	if gotPath != "/pdns/forward/example.com" {
		t.Fatalf("robtex path %q", gotPath)
	}
	// NS rows are skipped as non-address records, wildcard names fail
	// the hostname guard, and the junk line is skipped unharmed.
	want := []string{"www.example.com", "old.example.com"}
	if len(hostnames) != len(want) || hostnames[0] != want[0] || hostnames[1] != want[1] {
		t.Fatalf("robtex hostnames %v, want %v", hostnames, want)
	}
	if count != 4 {
		t.Fatalf("robtex count %d, want 4 decoded rows", count)
	}
}

func TestFetchHackerTargetParsesHostPairs(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("q") != "example.com" {
			http.Error(w, "bad query", http.StatusBadRequest)
			return
		}
		_, _ = fmt.Fprint(w, "www.example.com,192.0.2.154\nmail.example.com,192.0.2.155\n")
	}))
	defer server.Close()

	client := swapEnumEndpoint(t, &http.Client{Timeout: 5 * time.Second},
		"api.hackertarget.com", server.URL)
	hostnames, _, err := fetchHackerTarget(context.Background(), client, "example.com")
	if err != nil {
		t.Fatalf("fetchHackerTarget: %v", err)
	}
	want := []string{"www.example.com", "mail.example.com"}
	if len(hostnames) != len(want) || hostnames[0] != want[0] || hostnames[1] != want[1] {
		t.Fatalf("hackertarget hostnames %v, want %v", hostnames, want)
	}
}

func TestFetchMnemonicPaginatesAndFilters(t *testing.T) {
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		offset := r.URL.Query().Get("offset")
		if offset == "0" {
			// Full first page forces the walk to continue; the wildcard
			// row exercises the hostname filter (rrtype is A throughout,
			// so the rrtype filter has no row to reject here).
			var rows string
			for i := 0; i < mnemonicPageSize-1; i++ {
				rows += fmt.Sprintf(
					`{"query":"h%d.example.com","answer":"192.0.2.1","rrtype":"A"},`, i)
			}
			rows += `{"query":"*.example.com","answer":"192.0.2.1","rrtype":"A"}`
			_, _ = fmt.Fprintf(w, `{"response":200,"responseCode":200,"data":[%s]}`, rows)
			return
		}
		// Second page: a partial page ends the walk.
		_, _ = fmt.Fprint(w, `{"responseCode":200,"data":[{"query":"mail.example.com",`+
			`"answer":"192.0.2.1","rrtype":"A"}]}`)
	}))
	defer server.Close()

	client := swapEnumEndpoint(t, &http.Client{Timeout: 5 * time.Second},
		"api.mnemonic.no", server.URL)
	hostnames, count, err := fetchMnemonic(context.Background(), client, "example.com")
	if err != nil {
		t.Fatalf("fetchMnemonic: %v", err)
	}
	if calls != 2 {
		t.Fatalf("mnemonic made %d calls, want 2 (full page then partial)", calls)
	}
	found := false
	for _, hostname := range hostnames {
		if hostname == "mail.example.com" {
			found = true
		}
		if hostname == "*.example.com" {
			t.Fatalf("mnemonic leaked a wildcard name: %v", hostnames)
		}
	}
	if !found {
		t.Fatalf("mnemonic missed the second page host: %v", hostnames)
	}
	// First page contributes pageSize rows (wildcard decoded but
	// filtered from hostnames), second page one.
	if count != mnemonicPageSize+1 {
		t.Fatalf("mnemonic count %d, want %d", count, mnemonicPageSize+1)
	}
}

// TestFetchShodanCTAcceptsBothShapes pins the live-target defect: the
// ctl.shodan.io hostnames endpoint has answered both an object
// {"hostnames":[...]} and a bare JSON array [...], and the decoder
// that expected only the object shape failed the whole source.
func TestFetchShodanCTAcceptsBothShapes(t *testing.T) {
	cases := []struct {
		name string
		body string
		want []string
	}{
		{"object shape", `{"hostnames":["www.example.com","mail.example.com","*.example.com"]}`,
			[]string{"www.example.com", "mail.example.com"}},
		{"bare array shape", `["www.example.com","mail.example.com","*.example.com"]`,
			[]string{"www.example.com", "mail.example.com"}},
		{"empty object", `{}`, nil},
		{"empty array", `[]`, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = fmt.Fprint(w, tc.body)
			}))
			defer server.Close()
			client := swapEnumEndpoint(t, &http.Client{Timeout: 5 * time.Second},
				"ctl.shodan.io", server.URL)
			hostnames, _, err := fetchShodanCT(context.Background(), client, "example.com")
			if err != nil {
				t.Fatalf("fetchShodanCT: %v", err)
			}
			if len(hostnames) != len(tc.want) {
				t.Fatalf("shodanct hostnames %v, want %v", hostnames, tc.want)
			}
			for i := range tc.want {
				if hostnames[i] != tc.want[i] {
					t.Fatalf("shodanct hostnames %v, want %v", hostnames, tc.want)
				}
			}
		})
	}
}
