package stagekit

import (
	"errors"
	"fmt"
	"net"
	"testing"

	"github.com/forria64/sever/internal/discovery"
)

func TestIsDNSAbsence(t *testing.T) {
	typed := &discovery.ResolveError{Kind: discovery.ErrorNXDomain, Name: "dead.example.com"}
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{name: "nil", err: nil, want: false},
		{name: "typed nxdomain", err: typed, want: true},
		{name: "wrapped typed nxdomain", err: fmt.Errorf("resolve: %w", typed), want: true},
		{name: "typed server failure", err: &discovery.ResolveError{Kind: discovery.ErrorServerFailure}, want: false},
		{name: "typed timeout", err: &discovery.ResolveError{Kind: discovery.ErrorTimeout}, want: false},
		{name: "dns not found", err: &net.DNSError{Err: "no such host", IsNotFound: true}, want: true},
		{name: "dns timeout", err: &net.DNSError{Err: "i/o timeout", IsTimeout: true}, want: false},
		{name: "plain error", err: errors.New("context deadline exceeded"), want: false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := IsDNSAbsence(test.err); got != test.want {
				t.Fatalf("IsDNSAbsence(%v) = %v, want %v", test.err, got, test.want)
			}
		})
	}
}

func TestIsTypedNXDomainRejectsUntypedAbsence(t *testing.T) {
	typed := &discovery.ResolveError{Kind: discovery.ErrorNXDomain, Name: "dead.example.com"}
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{name: "nil", err: nil, want: false},
		{name: "typed nxdomain", err: typed, want: true},
		{name: "wrapped typed nxdomain", err: fmt.Errorf("wrapped: %w", typed), want: true},
		{name: "typed timeout", err: &discovery.ResolveError{Kind: discovery.ErrorTimeout}, want: false},
		{name: "dns not found", err: &net.DNSError{Err: "no such host", IsNotFound: true}, want: false},
		{name: "plain error", err: errors.New("nxdomain"), want: false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := IsTypedNXDomain(test.err); got != test.want {
				t.Fatalf("IsTypedNXDomain(%v) = %v, want %v", test.err, got, test.want)
			}
		})
	}
}

func TestIsNXDomainErrorText(t *testing.T) {
	tests := []struct {
		name string
		text string
		want bool
	}{
		{
			name: "no such host",
			text: "fetching https://hu.example.com/: dial tcp: lookup hu.example.com: no such host",
			want: true,
		},
		{name: "resolver nxdomain", text: "resolve name: kind 1: nxdomain", want: true},
		{name: "uppercase nxdomain", text: "lookup hu.example.com: NXDOMAIN", want: true},
		{name: "timeout", text: "fetching https://x.example.com/: context deadline exceeded", want: false},
		{name: "server failure", text: "fetching https://x.example.com/: server misbehaving", want: false},
		{name: "empty", text: "", want: false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := IsNXDomainErrorText(test.text); got != test.want {
				t.Fatalf("IsNXDomainErrorText(%q) = %v, want %v", test.text, got, test.want)
			}
		})
	}
}

func TestIsSchemeFallbackErrorText(t *testing.T) {
	tests := []struct {
		name string
		text string
		want bool
	}{
		{name: "connection refused", text: "dial tcp 192.0.2.1:443: connect: connection refused", want: true},
		{name: "tls against plaintext", text: "tls: first record does not look like a TLS handshake", want: true},
		{name: "tls handshake failure", text: "tls: handshake failure", want: true},
		{name: "http response to https", text: "server gave HTTP response to HTTPS client", want: true},
		{name: "dns absence", text: "dial tcp: lookup hu.example.com: no such host", want: false},
		{name: "timeout", text: "context deadline exceeded", want: false},
		{name: "answered 404", text: "https://x.example.com/: status 404", want: false},
		{name: "empty", text: "", want: false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := IsSchemeFallbackErrorText(test.text); got != test.want {
				t.Fatalf("IsSchemeFallbackErrorText(%q) = %v, want %v", test.text, got, test.want)
			}
		})
	}
}
