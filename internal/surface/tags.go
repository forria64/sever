package surface

import (
	"strings"

	"github.com/forria64/sever/internal/signatures"
)

// HostTagHit is one derived host tag and the signal source that matched.
type HostTagHit struct {
	Tag    string
	Source string
}

// DeriveHostTags matches host labels, path segments, CNAME suffixes,
// and ports against the signature host tag table.
func DeriveHostTags(
	hostname string, paths []string, cnames []string, ports []int, sigs *signatures.Sets,
) []HostTagHit {
	if sigs == nil || len(sigs.HostTags) == 0 {
		return nil
	}
	hostTokens := map[string]bool{}
	for _, label := range strings.Split(strings.ToLower(hostname), ".") {
		for _, token := range strings.Split(label, "-") {
			if token != "" {
				hostTokens[token] = true
			}
		}
	}
	pathTokens := map[string]bool{}
	for _, path := range paths {
		path = strings.ToLower(strings.SplitN(path, "?", 2)[0])
		for _, segment := range strings.Split(path, "/") {
			if segment != "" {
				pathTokens[segment] = true
			}
		}
	}
	portSet := map[int]bool{}
	for _, port := range ports {
		portSet[port] = true
	}
	var hits []HostTagHit
	seen := map[string]bool{}
	add := func(tag, source string) {
		key := tag + "\x00" + source
		if seen[key] {
			return
		}
		seen[key] = true
		hits = append(hits, HostTagHit{Tag: tag, Source: source})
	}
	for _, entry := range sigs.HostTags {
		for _, token := range entry.HostTokens {
			if hostTokens[token] {
				add(entry.Name, "hostname")
			}
		}
		for _, token := range entry.PathTokens {
			if pathTokens[token] {
				add(entry.Name, "path")
			}
		}
		for _, suffix := range entry.CNAMESuffixes {
			for _, cname := range cnames {
				cname = strings.ToLower(strings.TrimSuffix(cname, "."))
				if cname == suffix || strings.HasSuffix(cname, "."+suffix) {
					add(entry.Name, "cname")
				}
			}
		}
		for _, port := range entry.Ports {
			if portSet[port] {
				add(entry.Name, "port")
			}
		}
	}
	return hits
}
