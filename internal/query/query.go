// Package query is the shared read model for target evidence. It owns
// the section catalog, query dispatch, summaries, and log defaults so the
// MCP tool layer and the terminal UI read the same data with one contract.
package query

import (
	"context"
	"errors"
	"fmt"

	"github.com/forria64/sever/internal/store"
)

// Sentinel errors map storage outcomes to presenter decisions.
var (
	ErrUnknownSection = errors.New("unknown section")
	ErrUnknownGroup   = errors.New("unknown detail group")
	ErrRecordNotFound = errors.New("record not found")
	ErrNoStoredTarget = errors.New("no stored target")
	ErrInvalidHost    = errors.New("invalid host")
	ErrInvalidIP      = errors.New("invalid ip")
)

// Reader owns the read options and opens target handles from the store.
type Reader struct {
	store   *store.Store
	options Options
	status  StatusProvider
}

// Target is an open read handle for one target database.
type Target struct {
	domain  string
	db      *store.DB
	options Options
	status  StatusProvider
}

// New creates a reader over the shared target store.
func New(targetStore *store.Store, options Options) *Reader {
	return &Reader{store: targetStore, options: options}
}

// SetStatusProvider wires the shared live-run status source for summaries.
func (r *Reader) SetStatusProvider(provider StatusProvider) {
	r.status = provider
}

// OpenReadOnly returns a read handle for a stored target without creating,
// moving, or migrating files. It refuses a database whose schema version
// does not match this build.
func (r *Reader) OpenReadOnly(ctx context.Context, domain string) (*Target, error) {
	exists, err := r.store.Exists(domain)
	if err != nil {
		return nil, fmt.Errorf("checking target %s: %w", domain, err)
	}
	if !exists {
		return nil, fmt.Errorf("target %s: %w", domain, ErrNoStoredTarget)
	}
	db, err := r.store.OpenReadOnly(ctx, domain)
	if err != nil {
		return nil, fmt.Errorf("opening target %s: %w", domain, err)
	}
	return &Target{domain: domain, db: db, options: r.options, status: r.status}, nil
}

// Close releases the target database handle.
func (t *Target) Close() error {
	return t.db.Close()
}

// IsCurrent reports whether the backing database file is still the one
// this handle opened, so a cached reader notices deletion or replacement.
func (t *Target) IsCurrent() bool {
	return t.db.IsCurrent()
}
