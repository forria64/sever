// Package ip performs IP attribution (PTR, Cymru ASN, Cloudflare
// ranges, Shodan InternetDB) and expansion (RIPEstat announced
// prefixes, PTR reverse sweep). Data flows to the gate; private ranges
// are recorded but never probed.
package ip

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/forria64/sever/internal/fetch"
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

// maxAttributionBodyBytes caps the keyless attribution JSON reads
// (Cloudflare's prefix list, RIPEstat expansions): a hostile or broken
// endpoint cannot stream unbounded bytes into memory.
const maxAttributionBodyBytes = 8 << 20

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
	if err != nil {
		// PTR absence is a fact, but a transport failure is a source
		// problem: sibling lookups record theirs, so PTR breakage is
		// visible instead of reading as PTR absence. DNS absence
		// (rcode nxdomain, no PTR published) stays silent.
		var dnsErr *net.DNSError
		isAbsent := errors.As(err, &dnsErr) && dnsErr.IsNotFound
		if !isAbsent && attr.Error == "" {
			attr.Error = fmt.Sprintf("ptr: %v", err)
		}
	} else if len(names) > 0 {
		attr.PTR = strings.TrimSuffix(names[0], ".")
	}

	asn, country, prefix, asnErr := a.cymruASN(ctx, addr)
	attr.ASN, attr.Country, attr.Prefix = asn, country, prefix
	if asnErr != nil {
		attr.Error = fmt.Sprintf("cymru: %v", asnErr)
	} else if asn > 0 {
		asnName, nameErr := a.cymruASNName(ctx, asn)
		if nameErr != nil {
			if attr.Error == "" {
				attr.Error = fmt.Sprintf("cymru asn name: %v", nameErr)
			}
		} else {
			attr.ASNName = asnName
		}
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

// cymruASN queries Team Cymru's IP-to-ASN DNS interface. The IPv6
// branch nibble-reverses the address into the origin6 zone, the same
// reversed-hex encoding the IPv4 branch uses in dotted-octet form.
func (a *Attributor) cymruASN(ctx context.Context, addr netip.Addr) (int, string, string, error) {
	zone := "origin6.asn.cymru.com"
	if addr.Is4() {
		octets := addr.As4()
		zone = fmt.Sprintf("%d.%d.%d.%d.origin.asn.cymru.com",
			octets[3], octets[2], octets[1], octets[0])
	} else {
		const hexDigits = "0123456789abcdef"
		bytes := addr.As16()
		var reversed strings.Builder
		reversed.Grow(2 * len(bytes))
		for i := len(bytes) - 1; i >= 0; i-- {
			reversed.WriteByte(hexDigits[bytes[i]&0x0f])
			reversed.WriteByte('.')
			reversed.WriteByte(hexDigits[bytes[i]>>4])
			reversed.WriteByte('.')
		}
		zone = reversed.String() + zone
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

// cymruASNName queries Team Cymru's ASN-to-name record for one ASN.
func (a *Attributor) cymruASNName(ctx context.Context, asn int) (string, error) {
	txtCtx, cancel := context.WithTimeout(ctx, cymruQueryTimeout)
	defer cancel()
	txts, err := net.DefaultResolver.LookupTXT(txtCtx, fmt.Sprintf("AS%d.asn.cymru.com", asn))
	if err != nil {
		return "", err
	}
	if len(txts) == 0 {
		return "", fmt.Errorf("no asn name response")
	}
	return parseCymruASNName(txts[0])
}

// parseCymruASNName parses "ASN | country | registry | allocated | name".
func parseCymruASNName(record string) (string, error) {
	parts := strings.SplitN(record, " | ", 5)
	if len(parts) < 5 {
		return "", fmt.Errorf("unexpected cymru asn format: %q", record)
	}
	name := strings.TrimSpace(parts[4])
	if name == "" {
		return "", fmt.Errorf("empty cymru asn name: %q", record)
	}
	return name, nil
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
	// A non-numeric first token is a parse error, not ASN 0: the
	// hand-rolled digit loop silently yielded an in-band zero.
	asn, err := strconv.Atoi(asnField[0])
	if err != nil {
		return 0, "", "", fmt.Errorf("cymru asn %q: %w", asnField[0], err)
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
	if cloudflareCache != nil {
		ranges := cloudflareCache
		cloudflareCacheMu.Unlock()
		return ranges, nil
	}
	cloudflareCacheMu.Unlock()
	ranges, err := fetchCloudflareRanges(ctx, a.CloudflareAPI, a.HTTP)
	if err != nil {
		return nil, err
	}
	cloudflareCacheMu.Lock()
	defer cloudflareCacheMu.Unlock()
	// Double-checked store: a concurrent caller may have filled the
	// cache while this request was in flight.
	if cloudflareCache == nil {
		cloudflareCache = ranges
		return ranges, nil
	}
	return cloudflareCache, nil
}

func fetchCloudflareRanges(
	ctx context.Context, endpointOverride string, httpClient *http.Client,
) ([]netip.Prefix, error) {
	endpoint := endpointOverride
	if endpoint == "" {
		endpoint = CloudflareRangesURL
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	res, err := fetch.DoRaw(httpClient, req, maxAttributionBodyBytes)
	if err != nil {
		return nil, err
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status %d", res.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, maxAttributionBodyBytes))
	if err != nil {
		return nil, err
	}
	var payload struct {
		Result struct {
			IPv4CIDRs []string `json:"ipv4_cidrs"`
			IPv6CIDRs []string `json:"ipv6_cidrs"`
		} `json:"result"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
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
	return ranges, nil
}

// ResetCloudflareCache drops the cached prefix list (test hook).
func ResetCloudflareCache() {
	cloudflareCacheMu.Lock()
	defer cloudflareCacheMu.Unlock()
	cloudflareCache = nil
}
