package fakes

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

// Records is an in-memory ports.RecordStore. Match decides whether a record
// satisfies a query's filters (pass app.FieldSet.Match); Time gives a
// record's time for Since/Until. Every match is returned in one page.
type Records[T any] struct {
	Match func(domain.Query, T) bool
	Time  func(T) time.Time

	mu   sync.Mutex
	recs []T
}

var _ ports.RecordStore[domain.Finding] = (*Records[domain.Finding])(nil)

// Put implements ports.RecordStore.
func (s *Records[T]) Put(_ context.Context, recs ...T) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.recs = append(s.recs, recs...)
	return nil
}

func (s *Records[T]) matching(q domain.Query) []T {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []T
	for _, r := range s.recs {
		t := s.Time(r)
		if !q.Since.IsZero() && t.Before(q.Since) || !q.Until.IsZero() && !t.Before(q.Until) {
			continue
		}
		if s.Match(q, r) {
			out = append(out, r)
		}
	}
	return out
}

// Query implements ports.RecordStore.
func (s *Records[T]) Query(_ context.Context, q domain.Query) (domain.Page[T], error) {
	items := s.matching(q)
	return domain.Page[T]{Items: items, Scanned: len(items)}, nil
}

// Facets implements ports.RecordStore (not used by the fakes' callers).
func (s *Records[T]) Facets(context.Context, domain.Query, []string, int) (map[string][]domain.FacetCount, error) {
	return map[string][]domain.FacetCount{}, nil
}

// Get implements ports.RecordStore (not supported).
func (s *Records[T]) Get(context.Context, string) (T, bool, error) {
	var zero T
	return zero, false, nil
}

// Delete implements ports.RecordStore (not supported).
func (s *Records[T]) Delete(context.Context, domain.Query) (int, error) { return 0, nil }

// Suppressions is an in-memory ports.SuppressionStore.
type Suppressions struct {
	mu sync.Mutex
	m  []domain.Suppression
}

// Create implements ports.SuppressionStore.
func (s *Suppressions) Create(_ context.Context, x domain.Suppression) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m = append(s.m, x)
	return nil
}

// List implements ports.SuppressionStore.
func (s *Suppressions) List(context.Context) ([]domain.Suppression, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]domain.Suppression(nil), s.m...), nil
}

// Delete implements ports.SuppressionStore.
func (s *Suppressions) Delete(_ context.Context, id string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, x := range s.m {
		if x.ID == id {
			s.m = append(s.m[:i], s.m[i+1:]...)
			return true, nil
		}
	}
	return false, nil
}

// Notifier records delivered alerts per channel; Fail makes a channel fail.
type Notifier struct {
	mu   sync.Mutex
	Sent map[string][]domain.Alert
	Fail map[string]error
}

// Notify implements ports.AlertNotifier.
func (n *Notifier) Notify(_ context.Context, ch string, a domain.Alert) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if err := n.Fail[ch]; err != nil {
		return err
	}
	if n.Sent == nil {
		n.Sent = map[string][]domain.Alert{}
	}
	n.Sent[ch] = append(n.Sent[ch], a)
	return nil
}

// Feedback is an in-memory ports.FeedbackStore with the version check of
// the port (B50).
type Feedback struct {
	mu    sync.Mutex
	cases []domain.FeedbackCase
	rev   int
}

// List implements ports.FeedbackStore.
func (m *Feedback) List(context.Context) ([]domain.FeedbackCase, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]domain.FeedbackCase(nil), m.cases...), nil
}

// Put implements ports.FeedbackStore.
func (m *Feedback) Put(_ context.Context, c domain.FeedbackCase) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	// A stored case always has a version, so a missing one counts as "".
	i := slices.IndexFunc(m.cases, func(x domain.FeedbackCase) bool { return x.ID == c.ID })
	cur := ""
	if i >= 0 {
		cur = m.cases[i].Version
	}
	if c.Version != cur {
		return fmt.Errorf("%w: feedback case %s", ports.ErrConflict, c.ID)
	}
	m.rev++
	c.Version = strconv.Itoa(m.rev)
	if i < 0 {
		m.cases = append(m.cases, c)
	} else {
		m.cases[i] = c
	}
	return nil
}
