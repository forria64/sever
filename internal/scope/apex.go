package scope

import "golang.org/x/net/publicsuffix"

// ApexDomain promotes any subdomain to its registrable apex via the
// public suffix list.
func ApexDomain(host string) (string, error) {
	return publicsuffix.EffectiveTLDPlusOne(host)
}
