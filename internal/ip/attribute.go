// Package ip performs IP attribution (PTR, Cymru ASN, Cloudflare
// ranges, Shodan InternetDB) and expansion (RIPEstat announced
// prefixes, PTR reverse sweep). Data flows to the gate; private ranges
// are recorded but never probed.
package ip

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// Attribution is the per-IP outcome.
type Attribution struct {
	IP              string
	PTR             string
	ASN             int
	ASNName         string
	Prefix          string
	Country         string
	Proxied         bool
	InternetDBPorts []string
	InternetDBCPEs  []string
	InternetDBTags  []string
	Error           string
}

// PtrQueryTimeout bounds one reverse PTR lookup. Attribution inherits
// the run context; without a per-query bound a single dead resolver
// path holds the stage loop hostage.
const PtrQueryTimeout = 5 * time.Second

// cymruQueryTimeout bounds one Cymru IP-to-ASN TXT lookup, for the same
// reason as the PTR bound: the stage loop must never hang on one
// resolver path.
const cymruQueryTimeout = 5 * time.Second

// Attributor collects the HTTP endpoints the stage talks to; tests
// point it at httptest servers.
type Attributor struct {
	HTTP          *http.Client
	CloudflareAPI string
	// RIPEstatTimeout bounds each RIPEstat prefix fetch.
	RIPEstatTimeout time.Duration
}

// CloudflareRangesURL is the live prefix list endpoint.
const CloudflareRangesURL = "https://api.cloudflare.com/client/v4/ips"

// IsPrivate reports whether the address is in a range that must never
// be probed.
func IsPrivate(addr netip.Addr) bool {
	return addr.IsPrivate() ||
		addr.IsLoopback() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsUnspecified()
}

// DedupeIPs collapses the address list, keeping first occurrence.
func DedupeIPs(addrs []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, addr := range addrs {
		parsed, err := netip.ParseAddr(addr)
		if err != nil {
			continue
		}
		if parsed.Is4In6() {
			parsed = parsed.Unmap()
		}
		key := parsed.String()
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, key)
	}
	return out
}

// Attribute runs PTR, Cymru ASN, and Cloudflare membership for one IP.
// InternetDB lookups run through the paced walker, not here.
func (a *Attributor) Attribute(ctx context.Context, addr netip.Addr) (Attribution, error) {
	attr := Attribution{IP: addr.String()}

	// Bounded PTR: attribution inherits the run context, and a single
	// unbounded reverse lookup would hold the stage loop hostage.
	ptrCtx, cancel := context.WithTimeout(ctx, PtrQueryTimeout)
	defer cancel()
	names, err := net.DefaultResolver.LookupAddr(ptrCtx, addr.String())
	if err == nil && len(names) > 0 {
		attr.PTR = strings.TrimSuffix(names[0], ".")
	}

	asn, country, prefix, asnErr := a.cymruASN(ctx, addr)
	attr.ASN, attr.Country, attr.Prefix = asn, country, prefix
	if asnErr != nil {
		attr.Error = fmt.Sprintf("cymru: %v", asnErr)
	}

	proxied, err := a.cloudflareProxied(ctx, addr)
	if err != nil {
		if attr.Error == "" {
			attr.Error = fmt.Sprintf("cloudflare: %v", err)
		}
	} else {
		attr.Proxied = proxied
	}
	return attr, nil
}

// cymruASN queries Team Cymru's IP-to-ASN DNS interface.
func (a *Attributor) cymruASN(ctx context.Context, addr netip.Addr) (int, string, string, error) {
	zone := "origin6.asn.cymru.com"
	if addr.Is4() {
		octets := addr.As4()
		zone = fmt.Sprintf("%d.%d.%d.%d.origin.asn.cymru.com",
			octets[3], octets[2], octets[1], octets[0])
	}
	txtCtx, cancel := context.WithTimeout(ctx, cymruQueryTimeout)
	defer cancel()
	txts, err := net.DefaultResolver.LookupTXT(txtCtx, zone)
	if err != nil {
		return 0, "", "", err
	}
	if len(txts) == 0 {
		return 0, "", "", fmt.Errorf("no origin response")
	}
	return parseCymru(txts[0])
}

// parseCymru parses "ASN | prefix | country | registry | allocated".
func parseCymru(record string) (int, string, string, error) {
	parts := strings.Split(record, " | ")
	if len(parts) < 5 {
		return 0, "", "", fmt.Errorf("unexpected cymru format: %q", record)
	}
	asnField := strings.Fields(parts[0])
	if len(asnField) == 0 {
		return 0, "", "", fmt.Errorf("no ASN in %q", record)
	}
	asn := 0
	for _, r := range asnField[0] {
		if r < '0' || r > '9' {
			break
		}
		asn = asn*10 + int(r-'0')
	}
	return asn, parts[2], parts[1], nil
}

// cloudflareProxied checks the live prefix list (cached per process).
func (a *Attributor) cloudflareProxied(ctx context.Context, addr netip.Addr) (bool, error) {
	ranges, err := a.cloudflareRanges(ctx)
	if err != nil {
		return false, err
	}
	unmapped := addr
	if unmapped.Is4In6() {
		unmapped = unmapped.Unmap()
	}
	for _, prefix := range ranges {
		if prefix.Contains(unmapped) {
			return true, nil
		}
	}
	return false, nil
}

var (
	cloudflareCache   []netip.Prefix
	cloudflareCacheMu sync.Mutex
)

func (a *Attributor) cloudflareRanges(ctx context.Context) ([]netip.Prefix, error) {
	cloudflareCacheMu.Lock()
	defer cloudflareCacheMu.Unlock()
	if cloudflareCache != nil {
		return cloudflareCache, nil
	}
	endpoint := a.CloudflareAPI
	if endpoint == "" {
		endpoint = CloudflareRangesURL
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	res, err := a.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status %d", res.StatusCode)
	}
	var payload struct {
		Result struct {
			IPv4CIDRs []string `json:"ipv4_cidrs"`
			IPv6CIDRs []string `json:"ipv6_cidrs"`
		} `json:"result"`
	}
	if err := json.NewDecoder(res.Body).Decode(&payload); err != nil {
		return nil, err
	}
	var ranges []netip.Prefix
	for _, cidr := range append(payload.Result.IPv4CIDRs, payload.Result.IPv6CIDRs...) {
		prefix, err := netip.ParsePrefix(cidr)
		if err != nil {
			continue
		}
		ranges = append(ranges, prefix.Masked())
	}
	cloudflareCache = ranges
	return ranges, nil
}

// ResetCloudflareCache drops the cached prefix list (test hook).
func ResetCloudflareCache() {
	cloudflareCacheMu.Lock()
	defer cloudflareCacheMu.Unlock()
	cloudflareCache = nil
}
