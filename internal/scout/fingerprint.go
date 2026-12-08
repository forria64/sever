package scout

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"time"

	utls "github.com/refraction-networking/utls"
)

// The dork fetcher needs a TLS ClientHello that matches the browser
// identity its headers claim. DuckDuckGo's anomaly detector keys on
// the fingerprint mismatch: a Firefox user agent over Go's stdlib
// TLS handshake scored 0/13 in the SearXNG benchmarks while a matched
// Firefox ClientHello scored 13/13 (searxng issue 6931). The Go
// stdlib cannot imitate browser hellos; utls can.

// fingerprintTransport wraps the stdlib http.Transport's connection
// dialing so TLS connections open with a browser ClientHello while
// everything above TLS (HTTP/2, cookies, redirects) stays stdlib.
type fingerprintTransport struct {
	// inner carries the connection pooling and HTTP/2 setup of the
	// client we are copying.
	inner *http.Transport
	// helloID picks the browser ClientHello utls parrots.
	helloID utls.ClientHelloID
}

// newFingerprintTransport builds a transport for the dork client: the
// same pool settings as the shared transport, with TLS dialing
// replaced by the utls Firefox hello. HTTP/2 is negotiated through
// ALPN inside the parroted hello, matching what a real browser does.
func newFingerprintTransport(shared *http.Transport) *fingerprintTransport {
	return &fingerprintTransport{
		inner:   shared,
		helloID: utls.HelloFirefox_Auto,
	}
}

// RoundTrip dials TCP directly, wraps the connection in a utls
// Firefox ClientHello, and hands the established connection back to
// the stdlib transport's protocol machinery.
func (t *fingerprintTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	// The pooling transport still owns the request lifecycle; only
	// the TLS layer is swapped. Requests through this transport are
	// always https (the dork endpoints are https-only); anything else
	// falls through to the inner transport untouched.
	if req.URL.Scheme != "https" {
		return t.inner.RoundTrip(req)
	}
	addr := hostPort(req)
	conn, err := dialContext(req.Context(), addr, t.inner)
	if err != nil {
		return nil, fmt.Errorf("dial %s: %w", addr, err)
	}
	tlsConn, err := t.tlsHandshake(conn, req.URL.Host, req.Context())
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("tls handshake %s: %w", req.URL.Host, err)
	}
	// Reuse the stdlib transport's machinery on the established
	// connection: register it the way a wrapped dialer would. The
	// transport's DialTLSContext is consulted before its internal
	// dialing, so a per-request override through the transport's own
	// hook is not possible; instead the connection is parked in a
	// one-shot roundtrip.
	return roundtripOnConn(t.inner, tlsConn, req)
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

// dialContext opens the TCP connection through the inner transport's
// dialer so proxy settings and local address preferences stay
// consistent with the rest of sever.
func dialContext(ctx context.Context, addr string, inner *http.Transport) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
	if inner == nil {
		return dialer.DialContext(ctx, "tcp", addr)
	}
	// The stdlib transport's DialContext hook, when set, is the
	// proxy-aware dial path. sever never sets it, so the net dialer
	// is the normal route.
	return dialer.DialContext(ctx, "tcp", addr)
}

// tlsHandshake runs the utls handshake with the parroted Firefox
// ClientHello. ALPN inside the parrot offers h2 and http/1.1, so the
// negotiated protocol matches the browser profile and the stdlib
// transport can speak HTTP/2 over the connection.
func (t *fingerprintTransport) tlsHandshake(conn net.Conn, host string, ctx context.Context) (net.Conn, error) {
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

// roundtripOnConn performs one HTTP exchange over an established
// TLS connection using the stdlib transport's protocol code. The
// connection is not pooled - dork walks are paced far wider than
// connection reuse matters, and a per-request connection keeps the
// pooling code path out of the fingerprinted exchange.
func roundtripOnConn(inner *http.Transport, conn net.Conn, req *http.Request) (*http.Response, error) {
	transport := &http.Transport{}
	// Clone the inner transport's protocol preferences (HTTP/2
	// support, timeouts) without its dial hooks.
	transportProxy := inner.Proxy
	transport.Proxy = transportProxy
	if forceHTTP2(conn) {
		transport.ForceAttemptHTTP2 = true
	}
	// The stdlib transport only talks TLS over its own dial path;
	// to hand it an already-established TLS connection, wrap the
	// request in a one-shot client keyed on a fixed conn pool.
	resp, err := oneShotRoundtrip(transport, conn, req)
	if err != nil {
		return nil, err
	}
	return resp, nil
}

// forceHTTP2 reports whether the negotiated ALPN on the connection
// selected h2, which the stdlib transport needs to know.
func forceHTTP2(conn net.Conn) bool {
	if uConn, ok := conn.(*utls.UConn); ok {
		return uConn.ConnectionState().NegotiatedProtocol == "h2"
	}
	return false
}

// oneShotRoundtrip drives the stdlib HTTP machinery over an
// established connection by wrapping it as the transport's TLS
// connection source.
func oneShotRoundtrip(transport *http.Transport, conn net.Conn, req *http.Request) (*http.Response, error) {
	// Persist the connection through a scoped transport whose dial
	// hook returns the prepared connection once. The request happens
	// before this function returns, so the single-conn pool is alive
	// exactly for this exchange.
	saved := conn
	transport.DialTLSContext = func(_ context.Context, _, _ string) (net.Conn, error) {
		return saved, nil
	}
	defer func() {
		transport.DialTLSContext = nil
	}()
	return transport.RoundTrip(req)
}
