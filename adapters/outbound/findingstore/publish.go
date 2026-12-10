package findingstore

import (
	"context"
	"errors"
	"path/filepath"
	"time"

	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

// Store holds the findings and decisions collections of one directory.
type Store struct {
	Findings  *Collection[domain.Finding]
	Decisions *Collection[domain.DecisionEvent]
}

// OpenStore opens dir/findings and dir/decisions.
func OpenStore(dir string, cat *domain.Catalog, retention time.Duration) (*Store, error) {
	return openStore(dir, cat, Options{Retention: retention})
}

// OpenReader opens an existing store for queries only (Options.ReadOnly):
// it changes nothing on disk, so it is safe while a guard or worker writes
// the store (B398).
func OpenReader(dir string, cat *domain.Catalog) (*Store, error) {
	return openStore(dir, cat, Options{ReadOnly: true})
}

func openStore(dir string, cat *domain.Catalog, o Options) (*Store, error) {
	f, err := Open(filepath.Join(dir, "findings"), app.FindingFields(cat), o)
	if err != nil {
		return nil, err
	}
	d, err := Open(filepath.Join(dir, "decisions"), app.DecisionFields(), o)
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return &Store{Findings: f, Decisions: d}, nil
}

// Close closes both collections.
func (s *Store) Close() error { return errors.Join(s.Findings.Close(), s.Decisions.Close()) }

// Publish implements ports.FindingPublisher by storing findings.
func (s *Store) Publish(ctx context.Context, fs ...domain.Finding) error {
	return s.Findings.Put(ctx, fs...)
}

// PublishDecisions implements ports.DecisionPublisher by storing decisions.
func (s *Store) PublishDecisions(ctx context.Context, es ...domain.DecisionEvent) error {
	return s.Decisions.Put(ctx, es...)
}

var (
	_ ports.FindingPublisher  = (*Store)(nil)
	_ ports.DecisionPublisher = (*Store)(nil)
)

// TeeFindings publishes to every non-nil publisher; all are tried, errors
// are joined.
type TeeFindings []ports.FindingPublisher

// Publish implements ports.FindingPublisher.
func (t TeeFindings) Publish(ctx context.Context, fs ...domain.Finding) error {
	var errs []error
	for _, p := range t {
		if p != nil {
			errs = append(errs, p.Publish(ctx, fs...))
		}
	}
	return errors.Join(errs...)
}

// TeeDecisions publishes decisions to every non-nil publisher.
type TeeDecisions []ports.DecisionPublisher

// PublishDecisions implements ports.DecisionPublisher.
func (t TeeDecisions) PublishDecisions(ctx context.Context, es ...domain.DecisionEvent) error {
	var errs []error
	for _, p := range t {
		if p != nil {
			errs = append(errs, p.PublishDecisions(ctx, es...))
		}
	}
	return errors.Join(errs...)
}
