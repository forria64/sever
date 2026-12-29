package store

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/forria64/sever/internal/scope"
)

// LogLimits caps one log entry and its attached references.
type LogLimits struct {
	MaxEntryBytes      int
	MaxAgentEventChars int
	MaxRefs            int
	MaxRefBytes        int
}

// LogAppend is the single normalized append model shared by pipeline
// and agent log writers. Server entries carry Stage and Level; the
// shared writer formats the event envelope.
type LogAppend struct {
	Source   string
	RunID    int64
	TS       time.Time
	Phase    string
	Stage    string
	Level    string
	Target   string
	Event    string
	Observed string
	Scope    string
	Refs     []LogRef
}

// FormatServerLogEvent folds the server run, stage, and level into the
// free-form event text.
func FormatServerLogEvent(runID int64, stage, level, event string) string {
	return fmt.Sprintf("[run %d] [%s] [%s] %s", runID,
		strings.ToLower(strings.TrimSpace(stage)),
		strings.ToLower(strings.TrimSpace(level)),
		strings.TrimSpace(event))
}

// AppendLogEvent validates and writes one log row, enforcing the
// shared envelope, caps, and source-specific invariants.
func (d *DB) AppendLogEvent(ctx context.Context, entry LogAppend) (int64, error) {
	limits, err := d.logLimitsValue()
	if err != nil {
		return 0, err
	}
	normalized, err := normalizeLogAppend(entry, limits)
	if err != nil {
		return 0, err
	}
	refs, err := encodeLogRefs(normalized.Refs)
	if err != nil {
		return 0, wrap("encode log refs", err)
	}
	result, err := d.db.ExecContext(ctx,
		`INSERT INTO log_events (run_id, ts, host, event, detail,
		                         source, phase, scope, refs)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		normalized.RunID, normalized.TS.UTC().Format(time.RFC3339Nano),
		normalized.Target, normalized.Event, normalized.Observed,
		normalized.Source, normalized.Phase, normalized.Scope, refs)
	if err != nil {
		return 0, wrap("append log event", err)
	}
	id, err := result.LastInsertId()
	if err != nil {
		return 0, wrap("append log event id", err)
	}
	return id, nil
}

func normalizeLogAppend(entry LogAppend, limits LogLimits) (LogAppend, error) {
	entry.Source = strings.TrimSpace(entry.Source)
	entry.Phase = strings.TrimSpace(entry.Phase)
	entry.Stage = strings.TrimSpace(entry.Stage)
	entry.Level = strings.TrimSpace(entry.Level)
	entry.Target = strings.TrimSpace(entry.Target)
	entry.Observed = strings.TrimSpace(entry.Observed)
	entry.Scope = strings.TrimSpace(entry.Scope)
	if entry.TS.IsZero() {
		entry.TS = time.Now()
	}
	if entry.Scope != "" && !validLogScope(entry.Scope) {
		return LogAppend{}, fmt.Errorf("invalid log scope %q", entry.Scope)
	}
	refs, err := normalizeLogRefs(entry.Refs, limits)
	if err != nil {
		return LogAppend{}, err
	}
	entry.Refs = refs
	switch entry.Source {
	case LogSourceServer:
		if entry.RunID <= 0 {
			return LogAppend{}, fmt.Errorf("server log requires a positive run id")
		}
		if entry.Phase != LogPhaseScout {
			return LogAppend{}, fmt.Errorf("server log phase must be %q, got %q", LogPhaseScout, entry.Phase)
		}
		if entry.Stage == "" || entry.Level == "" {
			return LogAppend{}, fmt.Errorf("server log requires stage and level")
		}
		if !validLogScope(entry.Scope) {
			return LogAppend{}, fmt.Errorf("server log requires a valid scope, got %q", entry.Scope)
		}
		if entry.Event == "" {
			return LogAppend{}, fmt.Errorf("server log requires an event")
		}
		if strings.HasPrefix(entry.Event, "[run ") {
			return LogAppend{}, fmt.Errorf("server log event must be plain text, not a preformatted envelope")
		}
		entry.Event = FormatServerLogEvent(entry.RunID, entry.Stage, entry.Level, entry.Event)
		if entry.byteLength() > limits.MaxEntryBytes {
			return LogAppend{}, fmt.Errorf("log entry exceeds %d bytes", limits.MaxEntryBytes)
		}
	case LogSourceAgent:
		if entry.RunID != 0 {
			return LogAppend{}, fmt.Errorf("agent log must not carry a run id")
		}
		if !validAgentLogPhase(entry.Phase) {
			return LogAppend{}, fmt.Errorf("agent log requires a valid phase, got %q", entry.Phase)
		}
		if entry.Target == "" || entry.Event == "" || entry.Observed == "" {
			return LogAppend{}, fmt.Errorf("agent log requires target, event, and observed")
		}
		if entry.Scope == "" {
			return LogAppend{}, fmt.Errorf("agent log requires a scope")
		}
		if entry.byteLength() > limits.MaxEntryBytes {
			return LogAppend{}, fmt.Errorf("log entry exceeds %d bytes", limits.MaxEntryBytes)
		}
	default:
		return LogAppend{}, fmt.Errorf("invalid log source %q", entry.Source)
	}
	if entry.Source == LogSourceAgent &&
		utf8.RuneCountInString(entry.Event) > limits.MaxAgentEventChars {
		return LogAppend{}, fmt.Errorf(
			"agent event exceeds %d characters; state what was done in one short "+
				"sentence and put detail in observed", limits.MaxAgentEventChars)
	}
	return entry, nil
}

func (e LogAppend) byteLength() int {
	total := len(e.Target) + len(e.Event) + len(e.Observed) + len(e.Phase) + len(e.Scope) + len(e.Source)
	if len(e.Refs) > 0 {
		if encoded, err := encodeLogRefs(e.Refs); err == nil {
			total += len(encoded)
		}
	}
	return total
}

func (d *DB) logLimitsValue() (LogLimits, error) {
	if err := validateLogLimits(d.logLimits); err != nil {
		return LogLimits{}, err
	}
	return d.logLimits, nil
}

func validateLogLimits(limits LogLimits) error {
	if limits.MaxEntryBytes <= 0 || limits.MaxAgentEventChars <= 0 ||
		limits.MaxRefs <= 0 || limits.MaxRefBytes <= 0 {
		return fmt.Errorf("log limits must all be positive: %+v", limits)
	}
	return nil
}

func normalizeLogRefs(refs []LogRef, limits LogLimits) ([]LogRef, error) {
	if len(refs) > limits.MaxRefs {
		return nil, fmt.Errorf("log entry exceeds %d refs", limits.MaxRefs)
	}
	out := make([]LogRef, 0, len(refs))
	for _, ref := range refs {
		kind := strings.TrimSpace(ref.Kind)
		value := strings.TrimSpace(ref.Value)
		if kind == "" || value == "" {
			return nil, fmt.Errorf("log ref requires non-empty kind and value")
		}
		if len(kind) > limits.MaxRefBytes || len(value) > limits.MaxRefBytes {
			return nil, fmt.Errorf("log ref fields must be at most %d bytes", limits.MaxRefBytes)
		}
		out = append(out, LogRef{Kind: kind, Value: value})
	}
	return out, nil
}

func validAgentLogPhase(phase string) bool {
	switch phase {
	case LogPhaseScout, LogPhaseDueDiligence, LogPhaseCapture, LogPhaseTest, LogPhaseReport:
		return true
	default:
		return false
	}
}

func validLogScope(verdict string) bool {
	switch verdict {
	case LogScopeInScope, LogScopeOutOfScope, LogScopePassive:
		return true
	default:
		return false
	}
}

// LogScopeResolver snapshots the target's accepted scope once so each
// server log event does not re-read and re-parse the scope table. A
// failed load is not cached, so a later event with a fresh context can
// still derive scope.
type LogScopeResolver struct {
	db      *DB
	domain  string
	mu      sync.Mutex
	matcher scope.Matcher
	loaded  bool
}

// NewLogScopeResolver creates a lazy resolver for one target domain.
func (d *DB) NewLogScopeResolver(domain string) *LogScopeResolver {
	return &LogScopeResolver{db: d, domain: domain}
}

// ForTarget derives the scope verdict for one host, URL, or IP.
func (r *LogScopeResolver) ForTarget(ctx context.Context, target string) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.loaded {
		matcher, err := r.db.logScopeMatcher(ctx, r.domain)
		if err != nil {
			return "", err
		}
		r.matcher = matcher
		r.loaded = true
	}
	return logScopeVerdict(r.matcher, target), nil
}

// LogScopeForTarget derives the same scope verdict for server and
// agent log entries from the target's accepted scope.
func (d *DB) LogScopeForTarget(ctx context.Context, domain, target string) (string, error) {
	matcher, err := d.logScopeMatcher(ctx, domain)
	if err != nil {
		return "", err
	}
	return logScopeVerdict(matcher, target), nil
}

func (d *DB) logScopeMatcher(ctx context.Context, domain string) (scope.Matcher, error) {
	entries, err := d.ListAllScope(ctx)
	if err != nil {
		return scope.Matcher{}, err
	}
	apex, err := scope.ApexDomain(domain)
	if err != nil {
		return scope.Matcher{}, fmt.Errorf("scope apex: %w", err)
	}
	includes := make([]string, 0, len(entries))
	excludes := make([]string, 0, len(entries))
	for _, entry := range entries {
		if entry.Mode == string(scope.ModeExclude) {
			excludes = append(excludes, entry.Entry)
			continue
		}
		includes = append(includes, entry.Entry)
	}
	matcher, err := scope.Parse(includes, excludes, apex)
	if err != nil {
		return scope.Matcher{}, fmt.Errorf("stored scope: %w", err)
	}
	return matcher, nil
}

func logScopeVerdict(matcher scope.Matcher, target string) string {
	host, ok := logTargetHost(target)
	if !ok {
		return LogScopePassive
	}
	if addr, addrErr := netip.ParseAddr(host); addrErr == nil {
		if matcher.ExcludesIP(addr) {
			return LogScopeOutOfScope
		}
		if matcher.MatchesIP(addr) {
			return LogScopeInScope
		}
		// Hostname-scoped allowlists never decide IP verdicts: an
		// address the run's own hosts resolved to is run evidence,
		// not a scope breach.
		return LogScopePassive
	}
	if matcher.MatchesHost(host) {
		return LogScopeInScope
	}
	return LogScopeOutOfScope
}

func logTargetHost(target string) (string, bool) {
	target = strings.TrimSpace(target)
	if target == "" {
		return "", false
	}
	if strings.HasPrefix(target, "[") && strings.HasSuffix(target, "]") {
		target = target[1 : len(target)-1]
	}
	if addr, err := netip.ParseAddr(target); err == nil {
		return addr.String(), true
	}
	if strings.Contains(target, "://") {
		parsed, err := url.Parse(target)
		if err != nil {
			return "", false
		}
		return normalizeLogTargetHost(parsed.Hostname())
	}
	if index := strings.IndexAny(target, "/?#"); index >= 0 {
		target = target[:index]
	}
	if host, _, err := net.SplitHostPort(target); err == nil {
		target = host
	}
	return normalizeLogTargetHost(target)
}

func normalizeLogTargetHost(host string) (string, bool) {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if host == "" {
		return "", false
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.String(), true
	}
	if !strings.Contains(host, ".") {
		return "", false
	}
	for _, r := range host {
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' && r != '.' {
			return "", false
		}
	}
	if !validLogTargetHostname(host) {
		return "", false
	}
	return host, true
}

func validLogTargetHostname(host string) bool {
	if len(host) > 253 || strings.HasPrefix(host, ".") ||
		strings.HasSuffix(host, ".") || strings.Contains(host, "..") {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 ||
			strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return false
		}
	}
	return true
}
