package store

import (
	"context"
	"sort"
	"sync"

	"github.com/thureon/thureon/core/domain"
	"github.com/thureon/thureon/core/ports"
)

// MemoryApprovals is an in-process ApprovalStore (per guard replica). Run one
// guard replica for approvals or back it with a shared store (open item).
type MemoryApprovals struct {
	mu sync.Mutex
	m  map[string]domain.Approval
}

var _ ports.ApprovalStore = (*MemoryApprovals)(nil)

// Create implements ports.ApprovalStore.
func (s *MemoryApprovals) Create(_ context.Context, a domain.Approval) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.m == nil {
		s.m = map[string]domain.Approval{}
	}
	s.m[a.ID] = a
	return nil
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
	return s.filter(func(a domain.Approval) bool { return a.CallHash == h }), nil
}

// Update implements ports.ApprovalStore.
func (s *MemoryApprovals) Update(ctx context.Context, a domain.Approval) error {
	return s.Create(ctx, a)
}

// List implements ports.ApprovalStore.
func (s *MemoryApprovals) List(_ context.Context, st domain.ApprovalStatus) ([]domain.Approval, error) {
	return s.filter(func(a domain.Approval) bool { return st == "" || a.Status == st }), nil
}

func (s *MemoryApprovals) filter(keep func(domain.Approval) bool) []domain.Approval {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []domain.Approval
	for _, a := range s.m {
		if keep(a) {
			out = append(out, a)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Created.Before(out[j].Created) })
	return out
}
