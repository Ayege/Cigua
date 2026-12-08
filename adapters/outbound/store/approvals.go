package store

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

// MemoryApprovals is an in-process ApprovalStore (per guard replica). Run one
// guard replica for approvals or back it with a shared store (open item).
type MemoryApprovals struct {
	mu sync.Mutex
	m  map[string]domain.Approval
	// byHash and byAgent index the ids, so the per-call lookup and the
	// per-agent count do not scan every approval.
	byHash  map[string]map[string]struct{}
	byAgent map[string]map[string]struct{}
	rev     uint64 // source of Version
}

var (
	_ ports.ApprovalStore    = (*MemoryApprovals)(nil)
	_ ports.ApprovalSelector = (*MemoryApprovals)(nil)
	_ ports.ApprovalPruner   = (*MemoryApprovals)(nil)
)

// Create implements ports.ApprovalStore: an id is created once, and the
// checks of a pending approval and its write happen under one lock (B88).
func (s *MemoryApprovals) Create(_ context.Context, a domain.Approval, now time.Time, perAgent int) (domain.Approval, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.m == nil {
		s.m = map[string]domain.Approval{}
		s.byHash = map[string]map[string]struct{}{}
		s.byAgent = map[string]map[string]struct{}{}
	}
	if _, ok := s.m[a.ID]; ok {
		return a, fmt.Errorf("%w: approval %s exists", ports.ErrConflict, a.ID)
	}
	if got, err := ports.AdmitApproval(a, now, perAgent, s.pick(s.byAgent[a.Agent], keepAll)); err != nil {
		return got, err
	}
	s.put(a)
	return s.m[a.ID], nil
}

// keepAll keeps every approval.
func keepAll(domain.Approval) bool { return true }

// put stores a under a new version. The caller holds mu.
func (s *MemoryApprovals) put(a domain.Approval) {
	s.remove(a.ID)
	s.rev++
	a.Version = strconv.FormatUint(s.rev, 10)
	s.m[a.ID] = a
	index(s.byHash, a.CallHash, a.ID)
	index(s.byAgent, a.Agent, a.ID)
}

// remove deletes an approval and its index entries. The caller holds mu.
func (s *MemoryApprovals) remove(id string) {
	old, ok := s.m[id]
	if !ok {
		return
	}
	delete(s.m, id)
	unindex(s.byHash, old.CallHash, id)
	unindex(s.byAgent, old.Agent, id)
}

func index(ix map[string]map[string]struct{}, key, id string) {
	if ix[key] == nil {
		ix[key] = map[string]struct{}{}
	}
	ix[key][id] = struct{}{}
}

func unindex(ix map[string]map[string]struct{}, key, id string) {
	delete(ix[key], id)
	if len(ix[key]) == 0 {
		delete(ix, key)
	}
}

// Get implements ports.ApprovalStore.
func (s *MemoryApprovals) Get(_ context.Context, id string) (domain.Approval, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.m[id]
	return a, ok, nil
}

// FindByHash implements ports.ApprovalStore.
func (s *MemoryApprovals) FindByHash(_ context.Context, h string) ([]domain.Approval, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.pick(s.byHash[h], keepAll), nil
}

// Update implements ports.ApprovalStore: a compare-and-swap on Version, so
// of two writers that read the same approval exactly one succeeds.
func (s *MemoryApprovals) Update(_ context.Context, a domain.Approval) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, ok := s.m[a.ID]
	if !ok || a.Version == "" || a.Version != cur.Version {
		return fmt.Errorf("%w: approval %s", ports.ErrConflict, a.ID)
	}
	s.put(a)
	return nil
}

// List implements ports.ApprovalStore.
func (s *MemoryApprovals) List(_ context.Context, st domain.ApprovalStatus) ([]domain.Approval, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.all(func(a domain.Approval) bool { return st == "" || a.Status == st }), nil
}

// Select implements ports.ApprovalSelector.
func (s *MemoryApprovals) Select(_ context.Context, q domain.ApprovalQuery) ([]domain.Approval, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if q.Agent != "" {
		return s.pick(s.byAgent[q.Agent], q.Matches), nil
	}
	return s.all(q.Matches), nil
}

// Prune implements ports.ApprovalPruner.
func (s *MemoryApprovals) Prune(_ context.Context, drop func(domain.Approval) bool) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for id, a := range s.m {
		if drop(a) {
			s.remove(id)
			n++
		}
	}
	return n, nil
}

// all returns the approvals keep selects, oldest first. The caller holds mu.
func (s *MemoryApprovals) all(keep func(domain.Approval) bool) []domain.Approval {
	var out []domain.Approval
	for _, a := range s.m {
		if keep(a) {
			out = append(out, a)
		}
	}
	return oldestFirst(out)
}

// pick is all over the approvals named by ids. The caller holds mu.
func (s *MemoryApprovals) pick(ids map[string]struct{}, keep func(domain.Approval) bool) []domain.Approval {
	var out []domain.Approval
	for id := range ids {
		if a := s.m[id]; keep(a) {
			out = append(out, a)
		}
	}
	return oldestFirst(out)
}

// oldestFirst orders by creation time, then id, so a listing is stable.
func oldestFirst(as []domain.Approval) []domain.Approval {
	sort.Slice(as, func(i, j int) bool {
		if !as[i].Created.Equal(as[j].Created) {
			return as[i].Created.Before(as[j].Created)
		}
		return as[i].ID < as[j].ID
	})
	return as
}
