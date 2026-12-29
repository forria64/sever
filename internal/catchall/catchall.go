// Package catchall computes per-zone content baselines for HTTP
// catch-alls: wildcarded zones where every name answers with the same
// application. Random probes under a zone establish the baseline
// fingerprint; discovered hosts whose responses match it are hall of
// mirrors, not distinct applications.
//
// The stage fails open in every direction it can: DNS transport
// failures are never evidence, wall-consistent responses are discarded
// rather than used, probe disagreement produces no baseline, and any
// fetch error on a host leaves it crawlable. Wrong suppression is the
// one failure this package refuses; a missed suppression is only
// crawl waste.
package catchall

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"

	"golang.org/x/sync/errgroup"
	"golang.org/x/time/rate"

	"github.com/forria64/sever/internal/fetch"
	"github.com/forria64/sever/internal/signatures"
)

// labelLength is the random hex label length for probe names, the
// same shape discovery's DNS wildcard probes use.
const labelLength = 24

// minimumSurvivors is the smallest probe pool a baseline may form
// from: one agreeing response is a coincidence, never a fingerprint.
const minimumSurvivors = 2

// Fetcher is the narrow HTTP surface the stage needs, satisfied by
// *fetch.Client. Results are the fetch package's own type; the wall
// check reads its Headers field.
type Fetcher interface {
	Get(ctx context.Context, rawURL string) (fetch.Result, error)
}

// Resolver is the narrow DNS surface the stage needs, satisfied by
// discovery's resolver.
type Resolver interface {
	LookupHost(ctx context.Context, name string) ([]net.IPAddr, error)
}

// responseView is one HTTP response as the tuple computation and wall
// check see it: the projection of a fetch.Result the stage needs.
type responseView struct {
	StatusCode int
	Headers    http.Header
	Body       []byte
}

// Tuple is the response fingerprint compared across probes and hosts:
// status, body length, word count, line count, the reflection-aware
// normalized length, and the reflection mode.
type Tuple struct {
	Status int
	// Length is the raw body byte count. When the body reflects the
	// requested host, LenIsNorm marks Length as carrying the
	// normalized value instead, and the raw length stops comparing:
	// two pages of one template with different reflected names have
	// different raw lengths and identical normalized ones. A
	// reflecting and a non-reflecting response never match - a
	// mismatch means crawl, which is the safe direction.
	Length    int
	LenIsNorm bool
	// ReflectedMode records which name the body reflected: the full
	// host or its first label. Only same-mode tuples compare on the
	// normalized length - a full-host reflection and a first-label
	// reflection subtract different widths, so their normalized
	// values are not the same quantity and equal values are accident,
	// not template evidence.
	ReflectedMode int
	Words         int
	Lines         int
	NormLen       int
}

// Reflection modes recorded on a tuple.
const (
	reflectionNone = iota
	reflectionFullHost
	reflectionFirstLabel
)

// equalTuples reports whether two tuples describe the same page.
// Status, words, and lines always compare. The length dimension is
// reflection-aware: two non-reflecting responses compare on raw
// length, two same-mode reflecting responses compare on normalized
// length, and tuples of different reflection modes never match - a
// mismatch means crawl, which is the safe direction.
func equalTuples(a, b Tuple) bool {
	if a.Status != b.Status || a.Words != b.Words || a.Lines != b.Lines {
		return false
	}
	if a.LenIsNorm != b.LenIsNorm {
		return false
	}
	if a.LenIsNorm && a.ReflectedMode != b.ReflectedMode {
		return false
	}
	return a.Length == b.Length
}

// computeTuple fingerprints one response. The host argument is the
// host the request was made against: the reflection probe looks for
// the full host first, then the host's first label. When the body
// reflects, Length carries the normalized value and LenIsNorm marks
// it.
func computeTuple(result responseView, host string) Tuple {
	body := string(result.Body)
	tuple := Tuple{
		Status: result.StatusCode,
		Length: len(result.Body),
		Words:  len(strings.Fields(body)),
		Lines:  strings.Count(body, "\n"),
	}
	tuple.NormLen, tuple.ReflectedMode = normalizedLength(body, tuple.Length, host)
	if tuple.ReflectedMode != reflectionNone {
		tuple.Length = tuple.NormLen
		tuple.LenIsNorm = true
	}
	return tuple
}

// normalizedLength subtracts the reflected host name from the body
// length when the body echoes it: full host preferred, first label as
// fallback. The second return is the reflection mode, so comparisons
// can require one source. A body that reflects nothing keeps its raw
// length.
func normalizedLength(body string, raw int, host string) (int, int) {
	lowered := strings.ToLower(body)
	full := strings.ToLower(host)
	if full != "" && strings.Contains(lowered, full) {
		return raw - len(full), reflectionFullHost
	}
	first, _, found := strings.Cut(full, ".")
	if found && first != "" && strings.Contains(lowered, first) {
		return raw - len(first), reflectionFirstLabel
	}
	return raw, reflectionNone
}

// IsWall reports whether one response hits any single wall marker:
// status code, header-name presence, header "name: value" prefix, or
// body regex. One hit is enough.
func IsWall(markers []signatures.WallMarker, result responseView) bool {
	for i := range markers {
		marker := &markers[i]
		if slices.Contains(marker.StatusCodes, result.StatusCode) {
			return true
		}
		for _, name := range marker.HeaderNames {
			if result.Headers.Get(name) != "" {
				return true
			}
		}
		if headerValuesMatch(marker.HeaderValues, result.Headers) {
			return true
		}
		for _, re := range marker.BodyRegexes {
			if re.Match(result.Body) {
				return true
			}
		}
	}
	return false
}

// IsWallResult reports whether a fetch result hits any wall marker.
func IsWallResult(markers []signatures.WallMarker, result fetch.Result) bool {
	return IsWall(markers, responseView{
		StatusCode: result.StatusCode,
		Headers:    result.Headers,
		Body:       result.Body,
	})
}

// headerValuesMatch checks the "name: value" prefixes against the raw
// header set. Marker values are lowercased at load; header names and
// values are lowercased here per comparison.
func headerValuesMatch(values []string, headers http.Header) bool {
	if len(values) == 0 {
		return false
	}
	var raw strings.Builder
	for name, headerValues := range headers {
		for _, value := range headerValues {
			raw.WriteString(strings.ToLower(name))
			raw.WriteString(": ")
			raw.WriteString(strings.ToLower(strings.TrimSpace(value)))
			raw.WriteString("\n")
		}
	}
	normalized := raw.String()
	for _, prefix := range values {
		if strings.HasPrefix(normalized, prefix) ||
			strings.Contains(normalized, "\n"+prefix) {
			return true
		}
	}
	return false
}

// NoBaselineReason names why a zone produced no baseline.
type NoBaselineReason string

const (
	// ReasonDNS: at least one probe label resolved NXDOMAIN, so the
	// zone carries no DNS wildcard and no HTTP catch-all.
	ReasonDNS NoBaselineReason = "dns"
	// ReasonError: resolver transport failed; failure is never
	// evidence.
	ReasonError NoBaselineReason = "error"
	// ReasonWall: every probe response was a bot-wall challenge.
	ReasonWall NoBaselineReason = "wall"
	// ReasonDisagree: survivors remained but no tuple held a majority.
	ReasonDisagree NoBaselineReason = "disagree"
	// ReasonThin: too few probes survived to vote.
	ReasonThin NoBaselineReason = "thin"
)

// Baseline is one zone's verdict. Exists marks a computed fingerprint;
// when it is absent, Reason says why. The counts are the evidence
// trail: probes sent, wall-discarded, and surviving.
type Baseline struct {
	Exists      bool
	Tuple       Tuple
	Reason      NoBaselineReason
	ProbesTotal int
	ProbesWall  int
	ProbesMatch int
}

// ZoneResult carries one zone's baseline and the hosts that matched
// it. Representative is the lexicographically smallest matched host,
// exempt from demotion so the wildcard app enters the normal crawl.
type ZoneResult struct {
	Zone     string
	Baseline Baseline
	Matched  []string
	// Representative is empty when nothing matched or no baseline
	// formed.
	Representative string
}

// Baseliner probes zones and matches hosts against the resulting
// baselines. Construct as a literal; zero Probes or Workers floor to
// one, and a zero Rate means unpaced (tests only).
type Baseliner struct {
	Fetch    Fetcher
	Resolver Resolver
	Markers  []signatures.WallMarker
	Probes   int
	Workers  int
	// Rate and Burst pace every fetch this package makes.
	Rate  float64
	Burst int
	// Logger receives the never-suppressing per-host match errors so a
	// repeated crypto/rand failure is visible in the run log.
	Logger *slog.Logger
}

// workerCount floors the worker limit at one: an errgroup limit of
// zero would block every spawn forever.
func (b *Baseliner) workerCount() int {
	if b.Workers < 1 {
		return 1
	}
	return b.Workers
}

// probeCount floors the probe count at one for the same reason.
func (b *Baseliner) probeCount() int {
	if b.Probes < 1 {
		return 1
	}
	return b.Probes
}

// limiter is a package-local token bucket so the catchall package
// never imports surface.
type limiter struct {
	bucket *rate.Limiter
}

func newLimiter(requestsPerSecond float64, burst int) *limiter {
	if burst < 1 {
		burst = 1
	}
	return &limiter{bucket: rate.NewLimiter(rate.Limit(requestsPerSecond), burst)}
}

func (l *limiter) wait(ctx context.Context) error {
	if l == nil {
		return nil
	}
	return l.bucket.Wait(ctx)
}

// pacer builds the fetch limiter; a non-positive rate means unpaced,
// which only tests construct.
func (b *Baseliner) pacer() *limiter {
	if b.Rate <= 0 {
		return nil
	}
	return newLimiter(b.Rate, b.Burst)
}

// randomLabel produces one 24-character hex label for a probe name.
func randomLabel() (string, error) {
	buf := make([]byte, labelLength/2)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("catchall label: %w", err)
	}
	return hex.EncodeToString(buf), nil
}

// resolves reports whether the name answers with addresses. Only a
// clean answer counts as DNS-wildcard evidence: NXDOMAIN and every
// other failure mean the zone is skipped, never probed.
func (b *Baseliner) resolves(ctx context.Context, name string) (bool, error) {
	addrs, err := b.Resolver.LookupHost(ctx, name)
	if err != nil {
		if isNXDomainError(err) {
			return false, nil
		}
		return false, err
	}
	return len(addrs) > 0, nil
}

// isNXDomainError reports whether the resolver error is typed DNS
// absence rather than a transport failure. The stdlib resolver shapes
// absence as a *net.DNSError with IsNotFound; anything else is
// transport, never evidence.
func isNXDomainError(err error) bool {
	if err == nil {
		return false
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return dnsErr.IsNotFound
	}
	var nxdomain interface{ IsNXDomain() bool }
	if errors.As(err, &nxdomain) {
		return nxdomain.IsNXDomain()
	}
	return false
}

// fetchResponse performs one paced GET and projects it to the
// response view the checks consume.
func (b *Baseliner) fetchResponse(ctx context.Context, bucket *limiter, rawURL string) (responseView, error) {
	if err := bucket.wait(ctx); err != nil {
		return responseView{}, err
	}
	fetchResult, err := b.Fetch.Get(ctx, rawURL)
	if err != nil {
		return responseView{}, err
	}
	return responseView{
		StatusCode: fetchResult.StatusCode,
		Headers:    fetchResult.Headers,
		Body:       fetchResult.Body,
	}, nil
}

// BaselineZone probes one zone with random labels and, when the
// evidence agrees, returns the baseline fingerprint. The resolve-first
// gate keeps un-wildcarded zones at DNS-lookup cost: any label that
// resolves NXDOMAIN ends the zone before a single fetch.
func (b *Baseliner) BaselineZone(ctx context.Context, zone string) (Baseline, error) {
	probes := b.probeCount()
	baseline := Baseline{ProbesTotal: probes}
	bucket := b.pacer()

	tuples := make([]Tuple, 0, probes)
	for i := 0; i < probes; i++ {
		label, err := randomLabel()
		if err != nil {
			return Baseline{}, err
		}
		host := label + "." + zone
		resolved, err := b.resolves(ctx, host)
		if err != nil {
			if ctx.Err() != nil {
				return Baseline{}, ctx.Err()
			}
			return Baseline{ProbesTotal: i + 1, Reason: ReasonError}, nil
		}
		if !resolved {
			return Baseline{ProbesTotal: i + 1, Reason: ReasonDNS}, nil
		}
		if ctx.Err() != nil {
			return Baseline{}, ctx.Err()
		}
		result, fetchErr := b.fetchResponse(ctx, bucket, "https://"+host+"/")
		if fetchErr != nil {
			if ctx.Err() != nil {
				return Baseline{}, ctx.Err()
			}
			// A failed probe fetch is non-evidence, not a wall.
			continue
		}
		if IsWall(b.Markers, result) {
			baseline.ProbesWall++
			continue
		}
		tuples = append(tuples, computeTuple(result, host))
	}
	baseline.ProbesMatch = len(tuples)
	if len(tuples) < minimumSurvivors {
		reason := ReasonThin
		if baseline.ProbesWall == probes {
			reason = ReasonWall
		}
		baseline.Reason = reason
		return baseline, nil
	}
	tuple, ok := majorityTuple(tuples)
	if !ok {
		baseline.Reason = ReasonDisagree
		return baseline, nil
	}
	baseline.Exists = true
	baseline.Tuple = tuple
	return baseline, nil
}

// majorityTuple returns the tuple held by strictly more than half the
// responses. Ties and pluralities fail: a fingerprint a third of the
// servers disagree with is not a fingerprint.
func majorityTuple(tuples []Tuple) (Tuple, bool) {
	counts := map[Tuple]int{}
	best := 0
	var bestTuple Tuple
	for _, tuple := range tuples {
		counts[tuple]++
		if counts[tuple] > best {
			best = counts[tuple]
			bestTuple = tuple
		}
	}
	if best*2 <= len(tuples) {
		return Tuple{}, false
	}
	return bestTuple, true
}

// ZoneMatches returns the discovered hosts under one zone whose root
// and random-path responses both match the zone baseline. Wall, error,
// and redirect responses are non-evidence: the host stays crawlable.
// Hosts arrive pre-sorted from the caller; the match list is sorted so
// the representative pick is deterministic.
func (b *Baseliner) ZoneMatches(ctx context.Context, zone string, baseline Baseline, hosts []string) ([]string, error) {
	if !baseline.Exists {
		return nil, nil
	}
	group, groupCtx := errgroup.WithContext(ctx)
	group.SetLimit(b.workerCount())
	bucket := b.pacer()

	var (
		mu      sync.Mutex
		matched []string
	)
	for _, host := range hosts {
		if groupCtx.Err() != nil {
			break
		}
		group.Go(func() error {
			ok, err := b.hostMatches(groupCtx, bucket, host, baseline)
			if err != nil {
				// Per-host fail-soft with a trace: the only error path is
				// crypto/rand, and it never suppresses, but silence here
				// would hide it.
				b.logHostMatchError(err)
				return nil
			}
			if ok {
				mu.Lock()
				matched = append(matched, host)
				mu.Unlock()
			}
			return nil
		})
	}
	// Every closure returns nil (the real error path was logged above),
	// so the wait cannot error; the return value is discarded per the
	// errcheck contract.
	_ = group.Wait()
	slices.Sort(matched)
	return matched, nil
}

// logHostMatchError records one host's non-evidence match error without
// failing the zone; it exists so the failure is never silent.
func (b *Baseliner) logHostMatchError(err error) {
	if b.Logger == nil {
		return
	}
	b.Logger.Warn("catchall host match error", "error", err)
}

// hostMatches runs the two-fetch match: root first, then a fresh
// random path. Both responses must equal the baseline tuple for the
// host to read as part of the hall of mirrors. A server with real
// subpaths fails the random-path check and stays fully crawlable.
func (b *Baseliner) hostMatches(ctx context.Context, bucket *limiter, host string, baseline Baseline) (bool, error) {
	pathLabel, err := randomLabel()
	if err != nil {
		return false, err
	}
	probes := []string{
		"https://" + host + "/",
		"https://" + host + "/" + pathLabel + "/",
	}
	for _, rawURL := range probes {
		result, fetchErr := b.fetchResponse(ctx, bucket, rawURL)
		if fetchErr != nil {
			// A transport error is never suppression evidence; the host
			// stays crawlable.
			return false, nil
		}
		if IsWall(b.Markers, result) {
			return false, nil
		}
		tuple := computeTuple(result, host)
		if !equalTuples(tuple, baseline.Tuple) {
			return false, nil
		}
	}
	return true, nil
}

// PickRepresentative returns the lexicographically smallest matched
// host, or the empty string when nothing matched.
func PickRepresentative(matched []string) string {
	if len(matched) == 0 {
		return ""
	}
	return slices.Min(matched)
}

// ZoneCandidates derives the strict ancestor suffixes of every host
// within the target apex, plus the apex itself always. Decomposition
// never crosses the apex: a host is only broken down to its own
// registrable parent chain, so foreign hosts add nothing, including
// hosts whose labels merely suffix-overlap the apex without belonging
// to it (sub.evilexample.com is not under example.com).
func ZoneCandidates(hosts []string, apex string) []string {
	seen := map[string]bool{apex: true}
	zones := []string{apex}
	for _, host := range hosts {
		host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
		for {
			dot := strings.Index(host, ".")
			if dot < 0 {
				break
			}
			host = host[dot+1:]
			if host == "" || (host != apex && !strings.HasSuffix(host, "."+apex)) {
				break
			}
			if !seen[host] {
				seen[host] = true
				zones = append(zones, host)
			}
		}
	}
	slices.Sort(zones)
	return zones
}
