package discovery

import (
	"context"
	"strings"
	"sync"
	"sync/atomic"
)

// Permutation wordlists (hardcoded law).
var permutationLabels = []string{
	"dev", "test", "stage", "staging", "uat", "qa", "api", "app", "admin",
	"portal", "vpn", "mail", "smtp", "imap", "webmail", "ns", "ns1", "ns2",
	"cdn", "static", "assets", "img", "images", "media", "files", "docs",
	"doc", "wiki", "blog", "shop", "store", "pay", "payment", "billing",
	"auth", "sso", "login", "id", "account", "accounts", "crm", "erp", "git",
	"gitlab", "jenkins", "ci", "build", "deploy", "internal", "intranet",
	"corp", "intra", "dmz", "db", "database", "sql", "redis", "cache", "mq",
	"kafka", "elastic", "monitor", "grafana", "kibana", "prometheus",
	"status", "nagios", "zabbix", "backup", "bak", "old", "legacy", "demo",
	"beta", "alpha", "sandbox", "preprod", "pre", "prod", "www2", "www3",
	"web", "www", "v2", "v1", "new", "edge", "lb", "proxy", "gw", "gateway",
	"mx", "mx1", "mx2", "relay", "out", "smtp2",
}

var permutationSuffixes = []string{
	"-dev", "-test", "-stage", "-staging", "-uat", "-qa", "-old", "-new",
	"-backup", "-bak", "-api", "-app", "-internal", "-ext", "-int", "-v2",
	"-v1", "-beta", "-demo", "-prod", "-preprod",
}

var wordlistNames = []string{
	"www", "mail", "webmail", "smtp", "pop", "imap", "ns", "ns1", "ns2",
	"vpn", "remote", "portal", "intranet", "internal", "extranet", "corp",
	"dev", "development", "test", "testing", "stage", "staging", "uat", "qa",
	"demo", "beta", "sandbox", "preprod", "prod", "production", "api",
	"apis", "app", "apps", "mobile", "m", "admin", "administrator", "panel",
	"cpanel", "whm", "mysql", "sql", "db", "database", "postgres", "redis",
	"mongo", "elastic", "mq", "rabbitmq", "kafka", "cache", "cdn", "static",
	"assets", "img", "images", "media", "files", "dl", "download", "uploads",
	"upload", "ftp", "sftp", "git", "svn", "hg", "jenkins", "ci", "cd",
	"build", "deploy", "wiki", "docs", "doc", "help", "support", "status",
	"monitor", "monitoring", "grafana", "kibana", "prometheus", "zabbix",
	"nagios", "sentry", "blog", "shop", "store", "checkout", "pay",
	"payment", "billing", "invoice", "auth", "sso", "login", "signin",
	"oauth", "id", "identity", "account", "accounts", "crm", "erp", "hr",
	"jira", "confluence", "slack", "teams", "meet", "video", "conference",
	"web", "www2", "www3", "old", "new", "v1", "v2", "backup", "bak",
	"archive", "gateway", "gw", "lb", "proxy", "edge", "node", "relay",
	"out", "mx", "mx1", "mx2", "autodiscover", "autoconfig", "caldav",
	"carddav", "cloud", "nextcloud", "owncloud", "sharepoint", "owa",
	"exchange", "lync", "sip", "skype", "zoom",
}

const (
	resolutionSource = "permutation"
	wordlistSource   = "wordlist"
)

// Candidate is one generated hostname with its source label.
type Candidate struct {
	Hostname string
	Source   string
}

// GenerateCandidates builds the permutation set: bare labels, the
// common-name wordlist, and prefix/suffix concatenations over every
// dot-part of every discovered hostname under target. The apex itself
// contributes no tokens, and constructed hostnames are validated with
// the shared hostname helper. Dedup keeps first writer.
func GenerateCandidates(discovered []string, target string) []Candidate {
	seen := map[string]bool{}
	var candidates []Candidate
	add := func(hostname, source string) {
		if !validHostname(hostname) || seen[hostname] {
			return
		}
		seen[hostname] = true
		candidates = append(candidates, Candidate{Hostname: hostname, Source: source})
	}
	for _, label := range permutationLabels {
		add(label+"."+target, resolutionSource)
	}
	for _, name := range wordlistNames {
		add(name+"."+target, wordlistSource)
	}
	for _, hostname := range discovered {
		local := trimSuffixFold(hostname, "."+target)
		for _, part := range splitLocal(local) {
			for _, prefix := range permutationLabels {
				if prefix != part {
					add(prefix+part+"."+target, resolutionSource)
				}
			}
			for _, suffix := range permutationSuffixes {
				add(part+suffix+"."+target, resolutionSource)
			}
		}
	}
	targetLower := strings.ToLower(strings.TrimSuffix(target, "."))
	tokenSeen := map[string]bool{}
	for _, hostname := range discovered {
		lowered := strings.ToLower(strings.TrimSuffix(hostname, "."))
		if lowered == targetLower || !strings.HasSuffix(lowered, "."+targetLower) {
			continue
		}
		local := lowered[:len(lowered)-len(targetLower)-1]
		for _, part := range splitLocal(local) {
			for _, token := range strings.Split(part, "-") {
				token = strings.ToLower(strings.TrimSpace(token))
				if !validDiscoveryToken(token) || tokenSeen[token] {
					continue
				}
				tokenSeen[token] = true
				add(token+"."+target, resolutionSource)
			}
		}
	}
	return candidates
}

func validDiscoveryToken(token string) bool {
	if token == "" || len(token) > 63 {
		return false
	}
	if token[0] == '-' || token[len(token)-1] == '-' {
		return false
	}
	for _, r := range token {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			continue
		}
		return false
	}
	return true
}

// trimSuffixFold strips suffix from s case-insensitively. Folding is
// byte-ASCII on purpose: the inputs are IDNA-ASCII hostnames, so
// strings.EqualFold's Unicode folding would compare runes the DNS
// namespace cannot contain.
func trimSuffixFold(s, suffix string) string {
	if len(s) >= len(suffix) && equalFold(s[len(s)-len(suffix):], suffix) {
		return s[:len(s)-len(suffix)]
	}
	return s
}

func equalFold(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		if lowerByte(a[i]) != lowerByte(b[i]) {
			return false
		}
	}
	return true
}

func lowerByte(b byte) byte {
	if b >= 'A' && b <= 'Z' {
		return b + ('a' - 'A')
	}
	return b
}

func splitLocal(local string) []string {
	if local == "" {
		return nil
	}
	var parts []string
	start := 0
	for i := 0; i <= len(local); i++ {
		if i == len(local) || local[i] == '.' {
			if i > start {
				parts = append(parts, local[start:i])
			}
			start = i + 1
		}
	}
	return parts
}

// ResolutionReport is the outcome of the bounded permutation stage.
// Skipped counts candidates dropped because the DNS budget ran out.
type ResolutionReport struct {
	Alive        []string
	QueriesSpent int
	Skipped      int
}

// QueryBudget is the shared DNS spend cap: one unit per candidate
// before its A/AAAA lookups.
type QueryBudget struct {
	remaining int64
	limit     int
}

// NewQueryBudget builds the budget.
func NewQueryBudget(limit int) *QueryBudget {
	return &QueryBudget{remaining: int64(limit), limit: limit}
}

// Spend takes one unit; false means exhausted.
func (b *QueryBudget) Spend() bool {
	for {
		current := b.remaining
		if current <= 0 {
			return false
		}
		if atomic.CompareAndSwapInt64(&b.remaining, current, current-1) {
			return true
		}
	}
}

// Remaining reports how many units are left.
func (b *QueryBudget) Remaining() int {
	return int(b.remaining)
}

// Limit reports the total budget size.
func (b *QueryBudget) Limit() int {
	return b.limit
}

// ResolveCandidates resolves the candidate set under the budget with
// the fixed worker width. Already-known names and the apex itself are
// skipped.
func ResolveCandidates(ctx context.Context, resolver Resolver, candidates []Candidate,
	budget *QueryBudget, known map[string]bool, target string, workers int,
) ResolutionReport {
	report := ResolutionReport{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	work := make(chan Candidate)

	for worker := 0; worker < workers; worker++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for candidate := range work {
				if known[candidate.Hostname] || candidate.Hostname == target {
					continue
				}
				// Cancellation before budget spend: a canceled stage must
				// not burn the remaining units on no-op candidates.
				if err := ctx.Err(); err != nil {
					continue
				}
				if !budget.Spend() {
					mu.Lock()
					report.Skipped++
					mu.Unlock()
					continue
				}
				addrs, err := resolver.LookupHost(ctx, candidate.Hostname)
				if err != nil || len(addrs) == 0 {
					continue
				}
				mu.Lock()
				report.Alive = append(report.Alive, candidate.Hostname)
				mu.Unlock()
			}
		}()
	}
	for _, candidate := range candidates {
		work <- candidate
	}
	close(work)
	wg.Wait()

	report.QueriesSpent = budget.limit - budget.Remaining()
	return report
}
