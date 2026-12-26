// Package pulse checks archived URL and host liveness and classifies
// responses as alive, redirect, dead, or failed.
package pulse

import (
	"context"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"

	"golang.org/x/net/html"

	"github.com/forria64/sever/internal/extract"
	"github.com/forria64/sever/internal/fetch"
	"github.com/forria64/sever/internal/signatures"
	"github.com/forria64/sever/internal/stagekit"
)

// Pulse classifications (hardcoded law).
const (
	ClassificationAlive    = "alive"
	ClassificationRedirect = "redirect"
	ClassificationDead     = "dead"
	ClassificationFailed   = "failed"
	ClassificationOther    = "other"
	ClassificationFallback = "fallback"
	ClassificationLoop     = "loop"
)

// deadStatuses are the unambiguous not-here codes.
var deadStatuses = map[int]bool{404: true, 410: true}

// PulseLimiter is the shared pacing interface (token bucket).
type PulseLimiter interface {
	Wait(ctx context.Context) error
}

// PulseChecker classifies archived URLs. One GET per URL with redirects
// not followed; paced through the shared limiter. OnResult, when set,
// fires once per completed check on the caller's goroutine contract -
// it must be safe for concurrent use.
type PulseChecker struct {
	Client   *fetch.Client
	Sigs     *signatures.Sets
	Limiter  PulseLimiter
	Workers  int
	Logger   *slog.Logger
	OnResult func(PulseResult)
}

// PulseResult is one classification outcome.
type PulseResult struct {
	URL            string
	Classification string
	StatusCode     int
	Title          string
	FinalURL       string
	// ErrorText carries the fetch error behind ClassificationFailed,
	// empty otherwise. DNSAbsent is the typed DNS-absence fact that
	// gates dormancy marking without reparsing error text.
	ErrorText   string
	DNSAbsent   bool
	DenialShape string
}

// shuffle returns the URLs in randomized order: a pulse burst should
// not walk the archive list in insert order.
func shuffle(urls []string) []string {
	shuffled := make([]string, len(urls))
	copy(shuffled, urls)
	rand.Shuffle(len(shuffled), func(i, j int) {
		shuffled[i], shuffled[j] = shuffled[j], shuffled[i]
	})
	return shuffled
}

// Run classifies every URL with the worker pool, in randomized order.
// Work is handed out through an atomic cursor rather than a channel:
// workers can all exit early (a canceled context, or a limiter that
// refuses every Wait), and a channel feed with no receivers would
// deadlock the stage with no error and no results.
func (p *PulseChecker) Run(ctx context.Context, urls []string) ([]PulseResult, error) {
	ordered := shuffle(urls)
	results := make([]PulseResult, len(ordered))
	var next atomic.Int64
	var wg sync.WaitGroup
	var mu sync.Mutex

	for worker := 0; worker < p.Workers; worker++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				index := int(next.Add(1)) - 1
				if index >= len(ordered) {
					return
				}
				select {
				case <-ctx.Done():
					return
				default:
				}
				if err := p.Limiter.Wait(ctx); err != nil {
					return
				}
				result := p.check(ctx, ordered[index])
				mu.Lock()
				results[index] = result
				mu.Unlock()
				if p.OnResult != nil {
					p.OnResult(result)
				}
			}
		}()
	}
	wg.Wait()

	if err := ctx.Err(); err != nil {
		return results, fmt.Errorf("pulse: %w", err)
	}
	return results, nil
}

func (p *PulseChecker) check(ctx context.Context, rawURL string) PulseResult {
	result, err := p.Client.GetNoFollow(ctx, rawURL)
	classification, keepsTitle := classify(rawURL, result)
	out := PulseResult{
		URL:            rawURL,
		Classification: classification,
		StatusCode:     result.StatusCode,
	}
	if err == nil {
		out.FinalURL = result.RedirectedTo
		if keepsTitle {
			out.Title = extractTitle(result.Body)
		}
		out.DenialShape = extract.ClassifyDenial(result.StatusCode, result.Headers, result.Body, "", p.Sigs)
	} else if result.Error != nil {
		out.ErrorText = result.Error.Error()
		out.DNSAbsent = stagekit.IsDNSAbsence(result.Error)
		out.DenialShape = extract.ClassifyDenial(result.StatusCode, result.Headers, result.Body,
			out.ErrorText, p.Sigs)
	}
	return out
}

// classify is the seven-way decision. A 200 with
// an extension-bearing URL answered as HTML is the shell fallback: the
// original resource is gone, only the SPA shell remains. A redirect
// onto the current URL is loop: the host answers, and a self-redirect
// is the fingerprint of an unpublished page whose redirect target was
// deleted - a finding, not a transport error.
func classify(url string, fetched fetch.Result) (string, bool) {
	if fetched.Error == nil {
		if fetched.RedirectedTo != "" {
			if isSelfRedirect(url, fetched.RedirectedTo) {
				return ClassificationLoop, false
			}
			return ClassificationRedirect, false
		}
		if fetched.StatusCode == http.StatusOK {
			if isShellFallback(url, fetched.ContentType) {
				return ClassificationFallback, false
			}
			return ClassificationAlive, true
		}
		if deadStatuses[fetched.StatusCode] {
			return ClassificationDead, false
		}
		return ClassificationOther, false
	}
	if fetch.IsRedirectStatus(fetched.StatusCode) &&
		fetched.RedirectedTo != "" &&
		strings.Contains(fetched.Error.Error(), fetch.ErrSelfRedirect.Error()) {
		return ClassificationLoop, false
	}
	return ClassificationFailed, false
}

// isSelfRedirect resolves the Location against the URL and compares.
func isSelfRedirect(rawURL, location string) bool {
	target := extract.NormalizeURL(location, rawURL)
	return target != "" && strings.TrimSuffix(target, "/") == strings.TrimSuffix(rawURL, "/")
}

// isShellFallback: the URL carries a file extension but the response is
// HTML - single-page-app servers answer every path with the shell.
func isShellFallback(rawURL, contentType string) bool {
	parsedPath := extract.URLPath(rawURL)
	segment := parsedPath
	if idx := strings.LastIndex(segment, "/"); idx >= 0 {
		segment = segment[idx+1:]
	}
	segment = strings.TrimSuffix(segment, "/")
	if !strings.Contains(segment, ".") {
		return false
	}
	return fetch.IsHTML(contentType)
}

func extractTitle(body []byte) string {
	doc, err := html.Parse(strings.NewReader(string(body)))
	if err != nil {
		return ""
	}
	for node := doc; node != nil; node = extract.NextDocumentOrder(node) {
		if node.Type == html.ElementNode && node.Data == "title" {
			return strings.TrimSpace(extract.TextContent(node))
		}
	}
	return ""
}
