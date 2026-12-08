package scout

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"time"

	utls "github.com/refraction-networking/utls"
	"golang.org/x/net/http2"
)

// The dork fetcher needs a TLS ClientHello that matches the browser
// identity its headers claim. DuckDuckGo's anomaly detector keys on
// the fingerprint mismatch: a Firefox user agent over Go's stdlib
// TLS handshake scored 0/13 in the SearXNG benchmarks while a matched
// Firefox ClientHello scored 13/13 (searxng issue 6931). The Go
// stdlib cannot imitate browser hellos; utls can.

// fingerprintTransport drives the dork requests over a utls browser
// ClientHello with the parrot's native ALPN (h2 + http/1.1), then
// speaks HTTP/2 through the x/net http2 transport - the only stdlib-
// ecosystem path for HTTP/2 over a pre-established connection that is
// not a *tls.Conn. The stdlib http.Transport cannot play this role:
// its h2 dispatch reads the negotiated protocol only from connections
// of the concrete crypto/tls type (transport.go custom-dialer branch,
// the *tls.Conn type assertion), so a *utls.UConn degrades to
// HTTP/1.1-into-h2-socket and dies on malformed frames - the exact
// failure the live-target run exposed. The deprecation notice on
// http2.Transport points at http.Transport.Protocols, which cannot
// carry this case; the type remains fully supported by x/net.
type fingerprintTransport struct {
	// h2 speaks HTTP/2 over fingerprinted connections. Its dial hook
	// is replaced per request; it never dials on its own.
	h2 *http2.Transport
	// inner carries the shared transport's proxy preference for the
	// plain-HTTP fallback path.
	inner *http.Transport
	// helloID picks the browser ClientHello utls parrots.
	helloID utls.ClientHelloID
}

// newFingerprintTransport builds a transport for the dork client.
func newFingerprintTransport(shared *http.Transport) *fingerprintTransport {
	return &fingerprintTransport{
		h2:      &http2.Transport{},
		inner:   shared,
		helloID: utls.HelloFirefox_Auto,
	}
}

// RoundTrip dials TCP, wraps the connection in a utls browser
// ClientHello, and drives the request over HTTP/2 through the x/net
// transport.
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
	return t.roundtripH2(uConn, req)
}

// roundtripH2 drives one HTTP/2 exchange over the established utls
// connection by lending it to the transport's dial hook. The
// transport pools connections per host; dork walks are paced far
// wider than reuse matters, and idle connections close with the
// run's client.
func (t *fingerprintTransport) roundtripH2(conn *utls.UConn, req *http.Request) (*http.Response, error) {
	transport := t.h2
	transport.DialTLSContext = func(_ context.Context, _, _ string, _ *tls.Config) (net.Conn, error) {
		return conn, nil
	}
	defer func() {
		transport.DialTLSContext = nil
	}()
	return transport.RoundTrip(req)
}

// hostPort extracts the dial address from the request, defaulting the
// port like the stdlib does.
func hostPort(req *http.Request) string {
	host := req.URL.Host
	if _, _, err := net.SplitHostPort(host); err != nil {
		if req.URL.Scheme == "https" {
			host = net.JoinHostPort(host, "443")
		}
	}
	return host
}

// dialContext opens the TCP connection. Proxy settings live on the
// shared transport, and sever never sets them; the plain dialer is
// the route.
func dialContext(ctx context.Context, addr string) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
	return dialer.DialContext(ctx, "tcp", addr)
}

// tlsHandshake runs the utls handshake with the parroted Firefox
// ClientHello and its native ALPN (h2 and http/1.1), so the negotiated
// protocol matches the imitated browser exactly. The dork endpoints
// all negotiate h2; an http/1.1 answer fails the roundtrip with a
// protocol error, named as such.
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
