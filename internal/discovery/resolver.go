package discovery

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/miekg/dns"
)

// DNSResolver is the production Resolver backed by miekg/dns with a
// configurable upstream. Empty upstream uses the system
// /etc/resolv.conf servers. NXDOMAIN and SERVFAIL are typed so callers
// distinguish absence from breakage.
type DNSResolver struct {
	// Upstream is host:port; empty means the system resolver.
	Upstream string
	// QueryTimeout bounds one DNS exchange.
	QueryTimeout time.Duration
}

func (r *DNSResolver) timeout() time.Duration {
	if r.QueryTimeout > 0 {
		return r.QueryTimeout
	}
	return 5 * time.Second
}

// query runs one exchange and maps the outcome into typed errors.
// A truncated UDP answer is retried once over TCP: TXT-heavy records
// (SPF and DKIM chains) exceed the 4096-byte EDNS payload routinely.
func (r *DNSResolver) query(ctx context.Context, name, qtype string) (*dns.Msg, error) {
	message := new(dns.Msg)
	message.SetQuestion(dns.Fqdn(strings.ToLower(name)), dns.StringToType[qtype])
	message.SetEdns0(4096, false)

	server := r.upstream()
	client := &dns.Client{Timeout: r.timeout()}
	response, _, err := client.ExchangeContext(ctx, message, server)
	if err == nil && response.Truncated {
		tcpClient := &dns.Client{Timeout: r.timeout(), Net: "tcp"}
		response, _, err = tcpClient.ExchangeContext(ctx, message, server)
	}
	if err != nil {
		return nil, resolveWrap(name, err)
	}
	switch response.Rcode {
	case dns.RcodeSuccess:
		return response, nil
	case dns.RcodeNameError:
		return nil, &ResolveError{Kind: ErrorNXDomain, Name: name}
	case dns.RcodeServerFailure:
		return nil, &ResolveError{Kind: ErrorServerFailure, Name: name}
	default:
		return nil, &ResolveError{
			Kind: ErrorOther, Name: name,
			Err: fmt.Errorf("rcode %d", response.Rcode),
		}
	}
}

// upstream resolves the server address, falling back to the system
// resolver's first server.
func (r *DNSResolver) upstream() string {
	if r.Upstream != "" {
		if _, _, err := net.SplitHostPort(r.Upstream); err == nil {
			return r.Upstream
		}
		return net.JoinHostPort(r.Upstream, "53")
	}
	servers := systemServers()
	if len(servers) == 0 {
		return "127.0.0.1:53"
	}
	return servers[0]
}

// systemServers reads /etc/resolv.conf nameservers.
func systemServers() []string {
	config, err := dns.ClientConfigFromFile("/etc/resolv.conf")
	if err != nil || config == nil {
		return nil
	}
	var servers []string
	for _, server := range config.Servers {
		servers = append(servers, net.JoinHostPort(server, config.Port))
	}
	return servers
}

// LookupHost returns A/AAAA addresses for the name.
func (r *DNSResolver) LookupHost(ctx context.Context, name string) ([]net.IPAddr, error) {
	var addrs []net.IPAddr
	nxdomain := false
	sawNoError := false

	aResponse, aErr := r.query(ctx, name, "A")
	var familyErr error
	if aErr == nil {
		sawNoError = true
		for _, rr := range aResponse.Answer {
			if a, ok := rr.(*dns.A); ok && a.A != nil {
				addrs = append(addrs, net.IPAddr{IP: a.A})
			}
		}
	} else if isAbsence(aErr) {
		nxdomain = true
	} else {
		familyErr = aErr
	}

	aaaaResponse, aaaaErr := r.query(ctx, name, "AAAA")
	if aaaaErr == nil {
		sawNoError = true
		for _, rr := range aaaaResponse.Answer {
			if aaaa, ok := rr.(*dns.AAAA); ok && aaaa.AAAA != nil {
				addrs = append(addrs, net.IPAddr{IP: aaaa.AAAA})
			}
		}
	} else if isAbsence(aaaaErr) {
		nxdomain = true
	} else if familyErr == nil {
		familyErr = aaaaErr
	}

	if len(addrs) > 0 {
		return addrs, nil
	}
	if familyErr != nil {
		return nil, familyErr
	}
	if nxdomain && !sawNoError {
		return nil, &ResolveError{Kind: ErrorNXDomain, Name: name}
	}
	// The name answered NXDOMAIN-free on at least one family or
	// holds no A or AAAA records: existing-without-address, not
	// absence.
	return nil, nil
}

// LookupCNAME returns the canonical target, empty when none.
func (r *DNSResolver) LookupCNAME(ctx context.Context, name string) (string, error) {
	response, err := r.query(ctx, name, "CNAME")
	if err != nil {
		return "", err
	}
	for _, rr := range response.Answer {
		if cname, ok := rr.(*dns.CNAME); ok {
			return strings.ToLower(strings.TrimSuffix(cname.Target, ".")), nil
		}
	}
	return "", nil
}

// LookupTXT returns the TXT strings for the name, one value per RR.
// The per-255-byte character-strings inside one TXT RR join into that
// RR's value: a DKIM key or long SPF record split across
// character-strings is a single record, never N fragments.
func (r *DNSResolver) LookupTXT(ctx context.Context, name string) ([]string, error) {
	response, err := r.query(ctx, name, "TXT")
	if err != nil {
		return nil, err
	}
	var values []string
	for _, rr := range response.Answer {
		if txt, ok := rr.(*dns.TXT); ok {
			values = append(values, strings.Join(txt.Txt, ""))
		}
	}
	return values, nil
}

// LookupMX returns the MX records.
func (r *DNSResolver) LookupMX(ctx context.Context, name string) ([]*net.MX, error) {
	response, err := r.query(ctx, name, "MX")
	if err != nil {
		return nil, err
	}
	var records []*net.MX
	for _, rr := range response.Answer {
		if mx, ok := rr.(*dns.MX); ok {
			records = append(records, &net.MX{
				Host: strings.TrimSuffix(mx.Mx, "."),
				Pref: mx.Preference,
			})
		}
	}
	return records, nil
}

// LookupNS returns the NS records.
func (r *DNSResolver) LookupNS(ctx context.Context, name string) ([]*net.NS, error) {
	response, err := r.query(ctx, name, "NS")
	if err != nil {
		return nil, err
	}
	var records []*net.NS
	for _, rr := range response.Answer {
		if ns, ok := rr.(*dns.NS); ok {
			records = append(records, &net.NS{Host: strings.TrimSuffix(ns.Ns, ".")})
		}
	}
	return records, nil
}

// LookupSOA returns the SOA record, nil when absent.
func (r *DNSResolver) LookupSOA(ctx context.Context, name string) (*SOARecord, error) {
	response, err := r.query(ctx, name, "SOA")
	if err != nil {
		return nil, err
	}
	for _, rr := range response.Answer {
		if soa, ok := rr.(*dns.SOA); ok {
			return &SOARecord{
				Ns:      strings.TrimSuffix(soa.Ns, "."),
				Mbox:    strings.TrimSuffix(soa.Mbox, "."),
				Serial:  soa.Serial,
				Refresh: soa.Refresh,
				Retry:   soa.Retry,
				Expire:  soa.Expire,
				Minttl:  soa.Minttl,
			}, nil
		}
	}
	return nil, nil
}

// LookupCAA returns the CAA records.
func (r *DNSResolver) LookupCAA(ctx context.Context, name string) ([]*CAARecord, error) {
	response, err := r.query(ctx, name, "CAA")
	if err != nil {
		return nil, err
	}
	var records []*CAARecord
	for _, rr := range response.Answer {
		if caa, ok := rr.(*dns.CAA); ok {
			records = append(records, &CAARecord{
				Flag:  caa.Flag,
				Tag:   caa.Tag,
				Value: caa.Value,
			})
		}
	}
	return records, nil
}

// resolveWrap maps transport errors into the typed ResolveError.
func resolveWrap(name string, err error) error {
	if err == nil {
		return nil
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		if dnsErr.IsNotFound {
			return &ResolveError{Kind: ErrorNXDomain, Name: name, Err: err}
		}
		return &ResolveError{Kind: ErrorOther, Name: name, Err: err}
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return &ResolveError{Kind: ErrorTimeout, Name: name, Err: err}
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return &ResolveError{Kind: ErrorTimeout, Name: name, Err: err}
	}
	return &ResolveError{Kind: ErrorOther, Name: name, Err: err}
}
