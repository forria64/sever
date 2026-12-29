package discovery

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// startTestDNSServer runs a loopback UDP DNS server for one test.
func startTestDNSServer(t *testing.T, handler dns.HandlerFunc) string {
	t.Helper()
	packetConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	server := &dns.Server{PacketConn: packetConn, Handler: handler}
	go func() {
		_ = server.ActivateAndServe()
	}()
	t.Cleanup(func() {
		_ = server.Shutdown()
		_ = packetConn.Close()
	})
	return packetConn.LocalAddr().String()
}

// TestDNSResolverLookupHostClassifiesAbsence pins the NXDOMAIN path:
// an NXDOMAIN answer on A and AAAA must surface as a typed
// ResolveError instead of an empty successful lookup, while a
// NODATA answer stays an existing-without-address nil error.
func TestDNSResolverLookupHostClassifiesAbsence(t *testing.T) {
	upstream := startTestDNSServer(t, func(w dns.ResponseWriter, r *dns.Msg) {
		reply := new(dns.Msg)
		reply.SetReply(r)
		if strings.HasPrefix(r.Question[0].Name, "missing.") {
			reply.Rcode = dns.RcodeNameError
		}
		_ = w.WriteMsg(reply)
	})
	resolver := &DNSResolver{Upstream: upstream, QueryTimeout: 2 * time.Second}
	ctx := context.Background()

	addrs, err := resolver.LookupHost(ctx, "missing.example.com")
	if len(addrs) != 0 {
		t.Fatalf("NXDOMAIN returned addresses: %v", addrs)
	}
	var resolveErr *ResolveError
	if !errors.As(err, &resolveErr) || resolveErr.Kind != ErrorNXDomain {
		t.Fatalf("error = %v, want typed NXDOMAIN", err)
	}
	if !resolveErr.IsNXDomain() {
		t.Fatal("IsNXDomain must report true for the NXDOMAIN kind")
	}

	addrs, err = resolver.LookupHost(ctx, "empty.example.com")
	if err != nil {
		t.Fatalf("NODATA must not be classified as absence: %v", err)
	}
	if len(addrs) != 0 {
		t.Fatalf("NODATA returned addresses: %v", addrs)
	}
}

// TestDNSResolverLookupHostMixedNoErrorAndNXDomainIsNotAbsence pins the
// split-answer case: one family returning NOERROR/NODATA means the name
// exists even when the other family answers NXDOMAIN.
func TestDNSResolverLookupHostMixedNoErrorAndNXDomainIsNotAbsence(t *testing.T) {
	upstream := startTestDNSServer(t, func(w dns.ResponseWriter, r *dns.Msg) {
		reply := new(dns.Msg)
		reply.SetReply(r)
		if r.Question[0].Qtype == dns.TypeAAAA {
			reply.Rcode = dns.RcodeNameError
		}
		_ = w.WriteMsg(reply)
	})
	resolver := &DNSResolver{Upstream: upstream, QueryTimeout: 2 * time.Second}

	addrs, err := resolver.LookupHost(t.Context(), "split.example.com")
	if err != nil {
		t.Fatalf("NOERROR plus NXDOMAIN must not be classified as absence: %v", err)
	}
	if len(addrs) != 0 {
		t.Fatalf("split answer returned addresses: %v", addrs)
	}
}
