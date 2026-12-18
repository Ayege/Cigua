package flowstore_test

import (
	"context"
	"testing"
	"time"

	"github.com/ayege/cigua/adapters/outbound/flowstore"
	"github.com/ayege/cigua/adapters/outbound/flowstore/flowstoretest"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
	"github.com/ayege/cigua/core/ports/fakes"
)

func TestProvenanceContract(t *testing.T) {
	flowstoretest.Provenance(t, func(maxSessions, maxValues int) ports.ProvenanceStore {
		return &flowstore.Provenance{MaxSessions: maxSessions, MaxValues: maxValues}
	})
}

// The core's fake store passes the same contract, so core tests built on it
// see what production sees.
func TestFakeProvenanceContract(t *testing.T) {
	flowstoretest.Provenance(t, func(maxSessions, maxValues int) ports.ProvenanceStore {
		return &fakes.Provenance{MaxSessions: maxSessions, MaxValues: maxValues}
	})
}

func TestPlansContract(t *testing.T) {
	flowstoretest.Plans(t, func() ports.PlanStore { return &flowstore.Plans{} })
}

func TestA2ABindingsContract(t *testing.T) {
	flowstoretest.A2ABindings(t, func() ports.A2ABindingStore { return &flowstore.A2ABindings{} })
}

func TestReasoningItemsContract(t *testing.T) {
	flowstoretest.ReasoningItems(t, func() ports.ReasoningItemStore { return &flowstore.ReasoningItems{} })
}

// The store-wide bound saturates instead of growing: one agent's padding
// cannot take memory without limit.
func TestProvenanceTotalBound(t *testing.T) {
	s := &flowstore.Provenance{MaxTotal: 4}
	now := time.Now()
	hs := func(from, n int) []domain.ValueHash {
		var out []domain.ValueHash
		for i := from; i < from+n; i++ {
			out = append(out, domain.ValueHash{byte(i)})
		}
		return out
	}
	k1, k2 := domain.ProvenanceKey{Session: "1"}, domain.ProvenanceKey{Session: "2"}
	_ = s.Record(context.Background(), k1, domain.ProvenanceRecord{Label: domain.LabelUntrusted, Values: hs(0, 3)}, now, time.Minute)
	_ = s.Record(context.Background(), k2, domain.ProvenanceRecord{Label: domain.LabelUntrusted, Values: hs(10, 3)}, now, time.Minute)
	v, _ := s.Lookup(context.Background(), k2, hs(10, 3), now)
	if v.Saturated != domain.LabelUntrusted || len(v.Labels) != 1 {
		t.Fatalf("want session 2 saturated with one value kept, got %+v", v)
	}
	// Session 1 expires; its values are released.
	_ = s.Record(context.Background(), domain.ProvenanceKey{Session: "3"}, domain.ProvenanceRecord{Label: domain.LabelUntrusted, Values: hs(20, 3)}, now.Add(2*time.Minute), time.Minute)
	if v, _ := s.Lookup(context.Background(), domain.ProvenanceKey{Session: "3"}, hs(20, 3), now.Add(2*time.Minute)); v.Saturated != 0 || len(v.Labels) != 3 {
		t.Fatalf("expired values were not released: %+v", v)
	}
}

func TestFakeSessionsSeenContract(t *testing.T) {
	flowstoretest.SessionsSeen(t, func() (a, b ports.SessionSeenStore) {
		s := &fakes.SessionsSeen{}
		return s, s
	})
}

func TestPlaybookRunsContract(t *testing.T) {
	flowstoretest.PlaybookRuns(t, func() (a, b ports.PlaybookRunStore) {
		s := &flowstore.PlaybookRuns{}
		return s, s
	})
}

func TestFakePlaybookRunsContract(t *testing.T) {
	flowstoretest.PlaybookRuns(t, func() (a, b ports.PlaybookRunStore) {
		s := &fakes.PlaybookRuns{}
		return s, s
	})
}

func TestFakePolicyMarksContract(t *testing.T) {
	flowstoretest.PolicyMarks(t, func() (a, b ports.PolicyMarkStore) {
		s := &fakes.PolicyMarks{}
		return s, s
	})
}
