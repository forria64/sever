// Package enum probes signature wordlist paths against a calibrated
// absent-path baseline and records differential hits.
package enum

import (
	"context"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/forria64/sever/internal/catchall"
	"github.com/forria64/sever/internal/extract"
	"github.com/forria64/sever/internal/fetch"
	"github.com/forria64/sever/internal/pacing"
	"github.com/forria64/sever/internal/signatures"
)

// Wordlist enumeration probes the supplied path candidates against
// crawlable in-scope hosts. Random nonexistent paths calibrate each
// host's baseline response shape first; a candidate that answers
// outside that baseline is a hit. The baseline keeps soft-404 and
// catch-all hosts quiet, and token normalization keeps reflected
// candidate paths and dynamic response values out of the comparison.
const (
	// Hit kinds recorded on one enumeration hit.
	HitKindContent  = "content"
	HitKindRoute    = "route"
	HitKindRedirect = "redirect"

	baselineLabelLength      = 24
	minBaselineSurvivors     = 2
	baselineToleranceBytes   = 16
	baselineTolerancePercent = 20

	// Baseline templates use control-byte markers so re-masking with a
	// candidate token cannot collide with placeholders or substitutions.
	pathPlaceholder      = "{path}"
	baselineTokenMarker  = "\x00\x01\x02\x00"
	baselineUUIDMarker   = "\x00\x01\x02\x01"
	baselineHexMarker    = "\x00\x01\x02\x02"
	baselineNumMarker    = "\x00\x01\x02\x03"
	candidateTokenMarker = "\x00\x01\x02\x04"
)

// WordlistLimits bounds one enumeration pass.
type WordlistLimits struct {
	MaxRequests    int
	BaselineProbes int
	MaxBodyBytes   int64
	RatePerSecond  float64
	Burst          int
	Jitter         float64
}

// WordlistHit is one candidate path whose answer differed from its
// host's calibrated baseline.
type WordlistHit struct {
	Hostname       string
	Path           string
	URL            string
	Kind           string
	StatusCode     int
	ContentType    string
	BodyBytes      int
	RedirectTo     string
	BaselineStatus int
}

// WordlistSummary reports what one pass did: request and hit counts
// plus the conditions that end probing early.
type WordlistSummary struct {
	HostsProbed     int
	HostsWall       int
	HostsSkipped    int
	Requests        int
	Hits            int
	BudgetExhausted bool
	RateLimited     bool
}

// WordlistProber runs one wordlist enumeration pass. Construct as a
// literal with validated limits; a non-positive RatePerSecond means
// unpaced (tests only).
type WordlistProber struct {
	Fetch   *fetch.Client
	Markers []signatures.WallMarker
	Limits  WordlistLimits
	// InScope re-checks every host before any request. Nil admits all.
	InScope func(string) bool
	// OnHit receives each surviving differential hit after its host's
	// pass completes; an error aborts the pass.
	OnHit func(WordlistHit) error
	// OnHost runs once per host the pass finishes handling; hosts left
	// unhandled after budget exhaustion are not reported.
	OnHost func(host string)
	// Logf records per-host and stage events in the run log.
	Logf func(level, host, event, format string, args ...any)
}

// Probe probes every candidate path against the supplied hosts in
// order until the request budget is spent. Hosts are processed
// sequentially; within one host, random baseline probes calibrate the
// response shape first and each candidate compares against it. A 429
// stops the pass; a bot-wall challenge stops the current host;
// surviving hits call OnHit after the host's pass completes.
func (p *WordlistProber) Probe(
	ctx context.Context, hosts, candidates []string,
) (WordlistSummary, error) {
	if p.Fetch == nil || len(hosts) == 0 || len(candidates) == 0 {
		return WordlistSummary{}, nil
	}
	pass := &enumPass{
		pacer:      newEnumPacer(p.Limits.RatePerSecond, p.Limits.Burst, p.Limits.Jitter),
		prober:     p,
		candidates: candidates,
		left:       p.Limits.MaxRequests,
	}
	for _, host := range hosts {
		if ctx.Err() != nil {
			return pass.summary, ctx.Err()
		}
		if p.InScope != nil && !p.InScope(host) {
			pass.hostDone(host)
			continue
		}
		if pass.left < p.Limits.BaselineProbes {
			pass.summary.BudgetExhausted = true
			break
		}
		stop, err := pass.probeHost(ctx, host)
		if err != nil {
			return pass.summary, err
		}
		pass.hostDone(host)
		if stop {
			break
		}
	}
	return pass.summary, nil
}

// enumPass carries the mutable state of one enumeration pass.
type enumPass struct {
	pacer      *pacing.Throttle
	prober     *WordlistProber
	candidates []string
	left       int
	summary    WordlistSummary
}

func (p *enumPass) hostDone(host string) {
	if p.prober.OnHost != nil {
		p.prober.OnHost(host)
	}
}

func (p *enumPass) logf(level, host, event, format string, args ...any) {
	if p.prober.Logf != nil {
		p.prober.Logf(level, host, event, format, args...)
	}
}

func (p *enumPass) emit(hit WordlistHit) error {
	if p.prober.OnHit != nil {
		if err := p.prober.OnHit(hit); err != nil {
			return err
		}
	}
	p.summary.Hits++
	return nil
}

// probeHost calibrates one host and probes the wordlist against it.
// stop reports that the whole pass must end (rate limit or budget).
func (p *enumPass) probeHost(ctx context.Context, host string) (stop bool, err error) {
	baseline, outcome, calErr := p.calibrate(ctx, host)
	if calErr != nil {
		return false, calErr
	}
	switch outcome {
	case calibrationWall:
		p.summary.HostsWall++
		p.logf("warn", host, "wall detected", "challenge response during baseline calibration")
		return false, nil
	case calibrationUnavailable:
		p.summary.HostsSkipped++
		p.logf("warn", host, "no baseline", "baseline probes gave no usable response")
		return false, nil
	case calibrationUnstable:
		p.summary.HostsSkipped++
		p.logf("warn", host, "unstable baseline", "baseline probes disagreed; host skipped")
		return false, nil
	case calibrationRateLimited:
		p.summary.RateLimited = true
		p.logf("warn", host, "rate limited", "HTTP 429 during baseline calibration")
		return true, nil
	case calibrationOK:
	}
	examined := 0
	var pending []pendingHit
	defer func() {
		if flushErr := p.flushHits(host, pending, examined); flushErr != nil && err == nil {
			stop = false
			err = flushErr
		}
	}()
	probed := false
	for _, candidate := range p.candidates {
		if ctx.Err() != nil {
			return false, ctx.Err()
		}
		if p.left <= 0 {
			p.summary.BudgetExhausted = true
			p.logf("warn", host, "request budget exhausted", "%d requests", p.summary.Requests)
			return true, nil
		}
		if !probed {
			p.summary.HostsProbed++
			probed = true
		}
		examined++
		targetPath := candidate
		target := "https://" + host + targetPath
		token := strings.TrimPrefix(candidate, "/")
		res, fetchErr := p.request(ctx, target)
		if fetchErr != nil {
			if ctx.Err() != nil {
				return false, ctx.Err()
			}
			if errors.Is(fetchErr, fetch.ErrCrossHostRedirect) {
				var redirectErr *fetch.CrossHostRedirectError
				if errors.As(fetchErr, &redirectErr) {
					hit := WordlistHit{
						Hostname: host, Path: targetPath, URL: target,
						Kind: HitKindRedirect, BaselineStatus: baseline.Status,
						RedirectTo: redirectErr.To,
					}
					pending = append(pending, pendingHit{
						hit: hit, signature: "redirect|" + redirectErr.To,
					})
				}
			}
			continue
		}
		if res.StatusCode == http.StatusTooManyRequests {
			p.summary.RateLimited = true
			p.logf("warn", host, "rate limited", "HTTP 429 at %s; pass stopped", targetPath)
			return true, nil
		}
		if catchall.IsWallResult(p.prober.Markers, res) {
			p.summary.HostsWall++
			p.logf("warn", host, "wall detected", "challenge response at %s; host stopped", targetPath)
			return false, nil
		}
		shape := shapeOf(res, token)
		if baseline.matches(shape, token) {
			continue
		}
		hit := hitFromResponse(host, targetPath, target, res, baseline.Status)
		pending = append(pending, pendingHit{
			hit:       hit,
			signature: pendingSignature(hit, shape),
		})
	}
	return false, nil
}

// pendingSignature groups differential answers for blanket dominance:
// route-status hits group by kind and status because body variation
// across a WAF block rule is noise, and everything else groups by its
// exact normalized response shape.
func pendingSignature(hit WordlistHit, shape responseShape) string {
	if hit.Kind == HitKindRoute {
		return fmt.Sprintf("%s|%d", hit.Kind, hit.StatusCode)
	}
	return fmt.Sprintf("%s|%d|%s", hit.Kind, hit.StatusCode, shape.NormHash)
}

// blanketShapeMinHits is the minimum number of same-signature
// differential answers before a dominant shape is treated as a
// blanket block.
const blanketShapeMinHits = 4

// pendingHit is one differential hit waiting for its host's pass to
// finish so blanket response dominance can be judged first.
type pendingHit struct {
	hit       WordlistHit
	signature string
}

// flushHits emits one host's surviving hits after suppressing any
// dominant same-signature shape. Edge and WAF filters answer
// suspicious paths with the same 403 page while random baseline paths
// stay 404; storing a hit for every candidate turns one block rule
// into a fake route inventory and buries real hits. A signature must
// dominate both the hit set and the probed candidates, so a handful of
// real protected routes among many absent paths survives.
func (p *enumPass) flushHits(host string, pending []pendingHit, examined int) error {
	if len(pending) == 0 {
		return nil
	}
	counts := map[string]int{}
	for _, item := range pending {
		counts[item.signature]++
	}
	suppressed := map[string]bool{}
	for _, item := range pending {
		if suppressed[item.signature] {
			continue
		}
		count := counts[item.signature]
		if count < blanketShapeMinHits || count*2 < len(pending) || count*2 < examined {
			continue
		}
		suppressed[item.signature] = true
		p.logf("warn", host, "blanket response suppressed",
			"%d of %d differential answers (%d probed) shared kind=%s status=%d; dropped as a blanket block",
			count, len(pending), examined, item.hit.Kind, item.hit.StatusCode)
	}
	for _, item := range pending {
		if suppressed[item.signature] {
			continue
		}
		if err := p.emit(item.hit); err != nil {
			return err
		}
	}
	return nil
}

// request performs one paced GET inside the body cap.
func (p *enumPass) request(ctx context.Context, target string) (fetch.Result, error) {
	if p.pacer != nil {
		if err := p.pacer.Wait(ctx); err != nil {
			return fetch.Result{}, err
		}
	}
	if p.left > 0 {
		p.left--
	}
	p.summary.Requests++
	return p.prober.Fetch.GetWithCap(ctx, target, p.prober.Limits.MaxBodyBytes)
}

// calibrationOutcome names how one host's baseline calibration ended.
type calibrationOutcome int

const (
	calibrationOK calibrationOutcome = iota
	calibrationWall
	calibrationUnavailable
	calibrationUnstable
	calibrationRateLimited
)

// calibrate probes random nonexistent paths on one host and forms the
// baseline shape from the surviving responses.
func (p *enumPass) calibrate(
	ctx context.Context, host string,
) (baselineShape, calibrationOutcome, error) {
	probes := p.prober.Limits.BaselineProbes
	samples := make([]baselineProbe, 0, probes)
	for i := 0; i < probes; i++ {
		if ctx.Err() != nil {
			return baselineShape{}, calibrationUnavailable, ctx.Err()
		}
		label, err := baselineLabel()
		if err != nil {
			return baselineShape{}, calibrationUnavailable, err
		}
		target := "https://" + host + "/" + label
		res, fetchErr := p.request(ctx, target)
		if fetchErr != nil {
			if ctx.Err() != nil {
				return baselineShape{}, calibrationUnavailable, ctx.Err()
			}
			continue
		}
		if res.StatusCode == http.StatusTooManyRequests {
			return baselineShape{}, calibrationRateLimited, nil
		}
		if catchall.IsWallResult(p.prober.Markers, res) {
			return baselineShape{}, calibrationWall, nil
		}
		samples = append(samples, baselineProbe{
			Status:   res.StatusCode,
			Template: normalizeBaselineBody(string(res.Body), label),
		})
	}
	baseline, outcome := shapeBaseline(samples)
	return baseline, outcome, nil
}

// responseShape is the normalized view of one candidate response.
type responseShape struct {
	Status   int
	NormLen  int
	NormHash string
}

// baselineProbe is one surviving random-path response: its status and
// normalized template body with control-byte placeholders.
type baselineProbe struct {
	Status   int
	Template string
}

// baselineShape is one host's calibrated baseline.
type baselineShape struct {
	Status int
	// StableHash marks templates that matched identically across the
	// baseline probes; otherwise the baseline compares on the
	// normalized length band instead.
	StableHash bool
	Templates  []string
}

// matches reports whether a candidate answer falls inside the
// calibrated baseline, which makes it a non-hit. The candidate token is
// masked into the baseline templates too, so a template word that
// happens to equal a candidate path normalizes on both sides.
func (b baselineShape) matches(shape responseShape, token string) bool {
	if shape.Status != b.Status || len(b.Templates) == 0 {
		return false
	}
	if b.StableHash {
		template := templateForToken(b.Templates[0], token)
		return shape.NormHash == hashNormalized(template)
	}
	totalLen := 0
	minLen, maxLen := -1, -1
	for _, template := range b.Templates {
		length := len(templateForToken(template, token))
		if minLen < 0 || length < minLen {
			minLen = length
		}
		if length > maxLen {
			maxLen = length
		}
		totalLen += length
	}
	meanLen := totalLen / len(b.Templates)
	band := lenBand(meanLen)
	if maxLen-minLen > band {
		return false
	}
	diff := shape.NormLen - meanLen
	if diff < 0 {
		diff = -diff
	}
	return diff <= band
}

// shapeBaseline agrees a baseline from surviving random-path probes:
// every probe must share the status, and the normalized template either
// matches exactly or stays within a small length band. Anything else is
// unstable and the host goes untouched.
func shapeBaseline(probes []baselineProbe) (baselineShape, calibrationOutcome) {
	if len(probes) < minBaselineSurvivors {
		return baselineShape{}, calibrationUnavailable
	}
	first := probes[0]
	stable := true
	totalLen := 0
	minLen, maxLen := -1, -1
	for _, probe := range probes {
		if probe.Status != first.Status {
			return baselineShape{}, calibrationUnstable
		}
		if probe.Template != first.Template {
			stable = false
		}
		length := len(renderBaselineTemplate(probe.Template))
		if minLen < 0 || length < minLen {
			minLen = length
		}
		if length > maxLen {
			maxLen = length
		}
		totalLen += length
	}
	meanLen := totalLen / len(probes)
	baseline := baselineShape{
		Status:     first.Status,
		StableHash: stable,
	}
	if stable {
		baseline.Templates = []string{first.Template}
		return baseline, calibrationOK
	}
	if maxLen-minLen > lenBand(meanLen) {
		return baselineShape{}, calibrationUnstable
	}
	for _, probe := range probes {
		baseline.Templates = append(baseline.Templates, probe.Template)
	}
	return baseline, calibrationOK
}

func lenBand(meanLen int) int {
	return meanLen/baselineTolerancePercent + baselineToleranceBytes
}

// shapeOf projects one response to the comparison tuple. The requested
// token is masked before hashing, so a template page that echoes the
// requested path compares equal across candidates.
func shapeOf(res fetch.Result, token string) responseShape {
	normalized := normalizeBody(string(res.Body), token)
	return responseShape{
		Status:   res.StatusCode,
		NormLen:  len(normalized),
		NormHash: hashNormalized(normalized),
	}
}

func hashNormalized(normalized string) string {
	digest := sha256.Sum256([]byte(normalized))
	return hex.EncodeToString(digest[:])
}

var (
	longHexPattern   = regexp.MustCompile(`(?i)[0-9a-f]{16,}`)
	digitRunPattern  = regexp.MustCompile(`[0-9]{3,}`)
	baselineRenderer = strings.NewReplacer(
		baselineTokenMarker, pathPlaceholder,
		baselineUUIDMarker, "{uuid}",
		baselineHexMarker, "{hex}",
		baselineNumMarker, "{n}",
	)
	candidateRenderer = strings.NewReplacer(
		baselineTokenMarker, pathPlaceholder,
		candidateTokenMarker, pathPlaceholder,
		baselineUUIDMarker, "{uuid}",
		baselineHexMarker, "{hex}",
		baselineNumMarker, "{n}",
	)
)

// normalizeBody masks the requested token and dynamic response values
// (UUIDs, long hex strings, digit runs) so a wildcard page that echoes
// the candidate path or carries timestamps, nonces, and request IDs
// still compares equal to its baseline.
func normalizeBody(body, token string) string {
	if token != "" {
		body = maskToken(body, token, pathPlaceholder)
		if escaped := url.PathEscape(token); escaped != token {
			body = maskToken(body, escaped, pathPlaceholder)
		}
	}
	body = extract.UUIDPattern.ReplaceAllString(body, "{uuid}")
	body = longHexPattern.ReplaceAllString(body, "{hex}")
	return digitRunPattern.ReplaceAllString(body, "{n}")
}

// normalizeBaselineBody builds one baseline probe template with
// control-byte markers instead of readable placeholders, so a later
// candidate token mask cannot rewrite a placeholder.
func normalizeBaselineBody(body, token string) string {
	if token != "" {
		body = maskToken(body, token, baselineTokenMarker)
		if escaped := url.PathEscape(token); escaped != token {
			body = maskToken(body, escaped, baselineTokenMarker)
		}
	}
	body = extract.UUIDPattern.ReplaceAllString(body, baselineUUIDMarker)
	body = longHexPattern.ReplaceAllString(body, baselineHexMarker)
	return digitRunPattern.ReplaceAllString(body, baselineNumMarker)
}

func renderBaselineTemplate(template string) string {
	return baselineRenderer.Replace(template)
}

func templateForToken(template, token string) string {
	if token != "" {
		template = maskToken(template, token, candidateTokenMarker)
		if escaped := url.PathEscape(token); escaped != token {
			template = maskToken(template, escaped, candidateTokenMarker)
		}
	}
	return candidateRenderer.Replace(template)
}

// maskToken replaces whole-token occurrences with placeholder. A token
// is not masked when it is glued to letters or digits on either side:
// the candidate "admin" must not rewrite the word "administration" in
// a page that never reflected it.
func maskToken(body, token, placeholder string) string {
	if token == "" {
		return body
	}
	var out strings.Builder
	cursor := 0
	for cursor < len(body) {
		relative := strings.Index(body[cursor:], token)
		if relative < 0 {
			break
		}
		start := cursor + relative
		end := start + len(token)
		out.WriteString(body[cursor:start])
		if tokenBoundary(body, start, end) {
			out.WriteString(placeholder)
		} else {
			out.WriteString(token)
		}
		cursor = end
	}
	out.WriteString(body[cursor:])
	return out.String()
}

// tokenBoundary reports whether the token span [start, end) stands
// alone: the byte before it and the byte after it are not ASCII
// letters or digits.
func tokenBoundary(body string, start, end int) bool {
	if start > 0 && isASCIIAlnum(body[start-1]) {
		return false
	}
	if end < len(body) && isASCIIAlnum(body[end]) {
		return false
	}
	return true
}

func isASCIIAlnum(char byte) bool {
	return char >= 'a' && char <= 'z' || char >= 'A' && char <= 'Z' ||
		char >= '0' && char <= '9'
}

// hitFromResponse builds the hit row for one differential answer. The
// route-existence statuses 401, 403, and 405 take precedence, then a
// followed redirect (same-host, to a different final URL) classifies
// as redirect; everything else is content. redirect_to is set only
// for the redirect kind.
func hitFromResponse(
	host, targetPath, target string, res fetch.Result, baselineStatus int,
) WordlistHit {
	kind := HitKindContent
	switch res.StatusCode {
	case http.StatusUnauthorized, http.StatusForbidden, http.StatusMethodNotAllowed:
		kind = HitKindRoute
	}
	redirectTo := ""
	if kind != HitKindRoute && redirectedURL(res.FinalURL, target) {
		kind = HitKindRedirect
		redirectTo = res.FinalURL
	}
	return WordlistHit{
		Hostname:       host,
		Path:           targetPath,
		URL:            target,
		Kind:           kind,
		StatusCode:     res.StatusCode,
		ContentType:    fetch.ParseContentType(res.ContentType),
		BodyBytes:      len(res.Body),
		RedirectTo:     redirectTo,
		BaselineStatus: baselineStatus,
	}
}

// redirectedURL reports whether the final response URL moved to a
// different host, path, or query; a scheme change alone is not a
// redirect.
func redirectedURL(finalURL, originalURL string) bool {
	if finalURL == "" || finalURL == originalURL {
		return false
	}
	final, err := url.Parse(finalURL)
	if err != nil {
		return false
	}
	original, err := url.Parse(originalURL)
	if err != nil {
		return false
	}
	return final.Path != original.Path || final.RawQuery != original.RawQuery ||
		!strings.EqualFold(final.Host, original.Host)
}

// baselineLabel produces one random hex label for a nonexistent-path
// baseline probe.
func baselineLabel() (string, error) {
	buf := make([]byte, baselineLabelLength/2)
	if _, err := cryptorand.Read(buf); err != nil {
		return "", fmt.Errorf("enum baseline label: %w", err)
	}
	return hex.EncodeToString(buf), nil
}

// newEnumPacer returns a Throttle for enumeration probes; a
// non-positive rate means unpaced (tests only).
func newEnumPacer(requestsPerSecond float64, burst int, jitter float64) *pacing.Throttle {
	if requestsPerSecond <= 0 {
		return nil
	}
	return pacing.NewThrottle(requestsPerSecond, burst, jitter)
}
