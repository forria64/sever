package discovery

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"syscall"
	"time"

	utls "github.com/refraction-networking/utls"
	"golang.org/x/net/http2"

	"github.com/forria64/sever/internal/fetch"
)

// The dork fetcher needs a TLS ClientHello that matches the browser
// identity its headers claim. Search engines key on the fingerprint
// mismatch: a browser user agent over Go's stdlib TLS handshake
// scored 0/13 in the SearXNG benchmarks while a matched browser
// ClientHello scored 13/13 (searxng issue 6931). The Go stdlib cannot
// imitate browser hellos; utls can. The dork fetchers claim Chrome
// (browserUserAgent), so the hello is Chrome's.

// fingerprintTransport drives the dork requests over a utls browser
// ClientHello with the parrot's native ALPN (h2 + http/1.1), then
// speaks the protocol the server negotiated: HTTP/2 through the x/net
// http2 transport, HTTP/1.1 through the stdlib. Both are the only
// stdlib-ecosystem paths for their protocol over a pre-established
// connection that is not a *tls.Conn. The stdlib http.Transport
// cannot dispatch h2 in this shape: its h2 dispatch reads the
// negotiated protocol only from connections of the concrete
// crypto/tls type (transport.go custom-dialer branch, the *tls.Conn
// type assertion), so a *utls.UConn degrades to HTTP/1.1-into-h2-socket
// and dies on malformed frames - the exact failure the live-target run
// exposed. Handing the negotiated-http/1.1 connection to the h2
// transport fails the other way (the peer's HTTP/1.1 response read as
// frames), which the live Mojeek run exposed: its endpoint advertises
// http/1.1 only. The deprecation notice on http2.Transport points at
// http.Transport.Protocols, which cannot carry either case; the type
// remains fully supported by x/net.
//
// The per-request connection lending (a hook set and cleared around
// each RoundTrip) is race-free only under serial requests. Each dork
// engine gets its own fingerprintTransport for exactly that reason:
// engines fan out concurrently, walk pages serially, and a shared
// transport would lend one engine's negotiated connection to another
// engine's request.
type fingerprintTransport struct {
	// h2 speaks HTTP/2 over fingerprinted connections. Its dial hook
	// is replaced per request; it never dials on its own.
	//nolint:staticcheck // x/net/http2 transport carries the pre-established connection hook
	h2 *http2.Transport
	// h1 carries requests over connections whose handshake negotiated
	// no h2. The zero value speaks HTTP/1 only, so a lent *utls.UConn
	// dispatches as HTTP/1.1 without the *tls.Conn assertion the h2
	// path needs.
	h1 *http.Transport
	// inner carries the shared transport's proxy preference for the
	// plain-HTTP fallback path.
	inner *http.Transport
	// helloID picks the browser ClientHello utls parrots.
	helloID utls.ClientHelloID
}

// newFingerprintTransport builds a transport for the dork client.
// The hello is Chrome's: the pairing with the dork fetchers' Chrome
// browserUserAgent is the identity contract, set here so a UA change
// has one place to re-pair.
func newFingerprintTransport(shared *http.Transport) *fingerprintTransport {
	return &fingerprintTransport{
		h2:      &http2.Transport{IdleConnTimeout: 60 * time.Second}, //nolint:staticcheck // pre-established connection hook
		inner:   shared,
		h1:      &http.Transport{IdleConnTimeout: 60 * time.Second},
		helloID: utls.HelloChrome_Auto,
	}
}

// CloseIdleConnections closes every pooled transport this fingerprint
// transport owns.
func (t *fingerprintTransport) CloseIdleConnections() {
	t.h2.CloseIdleConnections() //nolint:staticcheck // pre-established connection hook
	t.h1.CloseIdleConnections()
	if t.inner != nil {
		t.inner.CloseIdleConnections()
	}
}

// RoundTrip dials TCP, wraps the connection in a utls browser
// ClientHello, and drives the request over the protocol the server
// negotiated.
func (t *fingerprintTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	// The dork endpoints are https-only; anything else falls through
	// to the inner transport untouched.
	if req.URL.Scheme != "https" {
		return t.inner.RoundTrip(req)
	}
	addr := hostPort(req)
	conn, err := dialContext(req.Context(), addr)
	if err != nil {
		return nil, fmt.Errorf("dial %s: %w", addr, err)
	}
	uConn, err := t.tlsHandshake(conn, req.URL.Host, req.Context())
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("tls handshake %s: %w", req.URL.Host, err)
	}
	if uConn.ConnectionState().NegotiatedProtocol == "h2" {
		return t.roundtripH2(uConn, req)
	}
	return t.roundtripH1(uConn, req)
}

// roundtripH2 drives one HTTP/2 exchange over the established utls
// connection by lending it to the transport's dial hook. The
// transport pools connections per host; dork walks are paced far
// wider than reuse matters, and idle connections close with the
// run's client.
func (t *fingerprintTransport) roundtripH2(conn *utls.UConn, req *http.Request) (*http.Response, error) {
	transport := t.h2
	used := false
	//nolint:staticcheck // pre-established connection hook
	transport.DialTLSContext = func(
		_ context.Context, _, _ string, _ *tls.Config,
	) (net.Conn, error) {
		used = true
		return conn, nil
	}
	defer func() {
		transport.DialTLSContext = nil //nolint:staticcheck // pre-established connection hook
		if !used {
			_ = conn.Close()
		}
	}()
	return transport.RoundTrip(req) //nolint:staticcheck // pre-established connection hook
}

// roundtripH1 drives one HTTP/1.1 exchange over the established utls
// connection, the shape for endpoints whose ALPN answer carries no h2
// (the live Mojeek run negotiated http/1.1). The connection lending
// follows the same per-engine serial contract as roundtripH2.
func (t *fingerprintTransport) roundtripH1(conn *utls.UConn, req *http.Request) (*http.Response, error) {
	transport := t.h1
	used := false
	transport.DialTLSContext = func(_ context.Context, _, _ string) (net.Conn, error) {
		used = true
		return conn, nil
	}
	defer func() {
		transport.DialTLSContext = nil
		if !used {
			_ = conn.Close()
		}
	}()
	return transport.RoundTrip(req)
}

// hostPort extracts the dial address from the request, defaulting the
// port like the stdlib does.
func hostPort(req *http.Request) string {
	host := req.URL.Host
	if _, _, err := net.SplitHostPort(host); err != nil {
		if req.URL.Scheme == "https" {
			host = net.JoinHostPort(host, defaultTLSPort)
		}
	}
	return host
}

// dialContext opens the TCP connection. Proxy settings live on the
// shared transport, and sever never sets them; the plain dialer is
// the route.
func dialContext(ctx context.Context, addr string) (net.Conn, error) {
	dialer := &net.Dialer{
		Timeout:   fingerprintDialTimeout,
		KeepAlive: fingerprintKeepAlive,
		Control: func(_, address string, _ syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return err
			}
			ip, err := netip.ParseAddr(host)
			if err != nil || fetch.IsBlockedDestination(ip) {
				return fmt.Errorf("blocked destination %q", host)
			}
			return nil
		},
	}
	return dialer.DialContext(ctx, "tcp", addr)
}

// The fingerprint transport's dial constants.
const (
	fingerprintDialTimeout = 15 * time.Second
	fingerprintKeepAlive   = 30 * time.Second
	defaultTLSPort         = "443"
)

// tlsHandshake runs the utls handshake with the parroted Chrome
// ClientHello and its native ALPN (h2 and http/1.1), so the negotiated
// protocol matches the imitated browser exactly. RoundTrip branches
// on the answer: h2 connections go through the x/net transport, the
// rest through the stdlib HTTP/1.1 path.
func (t *fingerprintTransport) tlsHandshake(conn net.Conn, host string, ctx context.Context) (*utls.UConn, error) {
	hostname, _, err := net.SplitHostPort(host)
	if err != nil {
		hostname = host
	}
	config := &utls.Config{ServerName: hostname}
	uConn := utls.UClient(conn, config, t.helloID)
	if err := uConn.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	return uConn, nil
}
