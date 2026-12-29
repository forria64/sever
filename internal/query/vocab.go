package query

import (
	"slices"

	"github.com/forria64/sever/internal/store"
)

// Read-model aliases keep consumers such as the TUI on the query
// package's shared read contract instead of importing store directly.
type (
	LogEvent       = store.LogEvent
	LogRef         = store.LogRef
	Run            = store.Run
	ScopeEntry     = store.ScopeEntry
	MailRecord     = store.MailRecord
	DeltaKindCount = store.DeltaKindCount
)

// Log source values mirror the store vocabulary for readers.
const (
	LogSourceAll    = store.LogSourceAll
	LogSourceServer = store.LogSourceServer
	LogSourceAgent  = store.LogSourceAgent
)

// Stages is the pipeline stage order reported in run rows.
var Stages = []string{
	"discovery", "ip", "gate", "catchall", "surface",
	"spec", "enum", "pulse", "takeover", "cve",
}

// LogSources is the closed source vocabulary for target log filters.
var LogSources = []string{
	store.LogSourceAll, store.LogSourceServer, store.LogSourceAgent,
}

// LogPhases is the closed log phase vocabulary.
var LogPhases = []string{
	store.LogPhaseScout, store.LogPhaseDueDiligence, store.LogPhaseCapture,
	store.LogPhaseTest, store.LogPhaseReport,
}

// LogScopes is the closed derived scope vocabulary.
var LogScopes = []string{
	store.LogScopeInScope, store.LogScopeOutOfScope, store.LogScopePassive,
}

// IsValidLogSource reports whether the value is a log source.
func IsValidLogSource(value string) bool {
	return slices.Contains(LogSources, value)
}

// IsValidLogPhase reports whether the value is an agent log phase.
func IsValidLogPhase(value string) bool {
	return slices.Contains(LogPhases, value)
}

// IsValidLogScope reports whether the value is a derived scope.
func IsValidLogScope(value string) bool {
	return slices.Contains(LogScopes, value)
}
