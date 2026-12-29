package jobs

import (
	"net/netip"

	"github.com/forria64/sever/internal/ip"
	"github.com/forria64/sever/internal/scope"
)

func isPrivateString(ipString string) bool {
	addr, err := netip.ParseAddr(ipString)
	if err != nil {
		return false
	}
	return ip.IsPrivate(addr)
}

// apexFor resolves a target domain to its registrable apex via the
// public suffix list. Discovery-stage scope checks need the apex before the
// surface stage computes its own; the error is collapsed to the empty
// string because a caller that cannot resolve an apex has no scope
// check to run, and every call site treats empty as "out of scope".
func apexFor(target string) string {
	apex, err := scope.ApexDomain(target)
	if err != nil {
		return ""
	}
	return apex
}
