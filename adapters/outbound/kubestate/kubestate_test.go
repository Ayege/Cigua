package kubestate

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/ayege/cigua/api/v1alpha1"
	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
	"github.com/ayege/cigua/core/ports/fakes"
)

func newStore(t *testing.T) *Store {
	t.Helper()
	s := runtime.NewScheme()
	if err := v1alpha1.AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	return &Store{Client: fake.NewClientBuilder().WithScheme(s).Build(), Namespace: "cigua-system"}
}

var now = time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)

// Two guard replicas share one store: an approval decided through one is
// usable through the other, and only once in total even when both race.
func TestSingleUseApprovalAcrossReplicas(t *testing.T) {
	st := newStore(t)
	clock := fakes.Clock{T: now}
	replicaA := &app.ApproveToolCalls{Store: st, Clock: clock, IDs: &fakes.IDGen{}}
	replicaB := &app.ApproveToolCalls{Store: st, Clock: clock, IDs: &fakes.IDGen{}}
	call := domain.ToolCall{Agent: "spiffe://x/agent", Server: "billing", Tool: "refund", Arguments: map[string]any{"amount": 480}}
	a, err := replicaA.Request(context.Background(), call, "refund needs approval")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := replicaB.Decide(context.Background(), a.ID, true, "alice", "verified"); err != nil {
		t.Fatalf("decide on another replica: %v", err)
	}
	var wg sync.WaitGroup
	results := make([]bool, 8)
	for i := range results {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			r := replicaA
			if i%2 == 1 {
				r = replicaB
			}
			ok, _, _ := r.Consume(context.Background(), call)
			results[i] = ok
		}(i)
	}
	wg.Wait()
	used := 0
	for _, ok := range results {
		if ok {
			used++
		}
	}
	if used != 1 {
		t.Fatalf("a single-use approval was used %d times across replicas", used)
	}
	got, _, _ := st.Get(context.Background(), a.ID)
	if got.Status != domain.ApprovalUsed || got.Approver != "alice" {
		t.Fatalf("stored approval: %+v", got)
	}
}

func TestStaleUpdateConflicts(t *testing.T) {
	st := newStore(t)
	a := domain.Approval{ID: "a1", CallHash: "h", Agent: "x", Tool: "t", Status: domain.ApprovalPending, Created: now, ExpiresAt: now.Add(time.Hour)}
	if err := st.Create(context.Background(), a); err != nil {
		t.Fatal(err)
	}
	first, _, _ := st.Get(context.Background(), "a1")
	second := first
	first.Status = domain.ApprovalApproved
	if err := st.Update(context.Background(), first); err != nil {
		t.Fatal(err)
	}
	second.Status = domain.ApprovalDenied
	if err := st.Update(context.Background(), second); !errors.Is(err, ports.ErrConflict) {
		t.Fatalf("stale update must conflict: %v", err)
	}
	if err := st.Update(context.Background(), domain.Approval{ID: "a1"}); !errors.Is(err, ports.ErrConflict) {
		t.Fatal("an update without a version must be refused")
	}
	if l, _ := st.List(context.Background(), domain.ApprovalApproved); len(l) != 1 {
		t.Fatalf("list approved: %+v", l)
	}
	if l, _ := st.FindByHash(context.Background(), "h"); len(l) != 1 || l[0].Version == "" {
		t.Fatalf("find by hash: %+v", l)
	}
}

// A quarantine created through one replica stops the agent at every replica.
func TestQuarantineSharedAcrossReplicas(t *testing.T) {
	st := newStore(t)
	clock := fakes.Clock{T: now}
	a := &app.Quarantines{Clock: clock, Store: st.QuarantineStore()}
	b := &app.Quarantines{Clock: clock, Store: st.QuarantineStore()}
	if _, err := a.Add(domain.Quarantine{Agent: "spiffe://x/rogue", Reason: "exfiltration", By: "alice"}); err != nil {
		t.Fatal(err)
	}
	if q, ok := b.Get("spiffe://x/rogue"); !ok || q.By != "alice" || q.Reason != "exfiltration" {
		t.Fatalf("replica B must see the quarantine: %+v %v", q, ok)
	}
	if _, err := a.Add(domain.Quarantine{Agent: "spiffe://x/rogue", Reason: "again", By: "bob"}); err != nil {
		t.Fatalf("re-quarantine must be idempotent: %v", err)
	}
	if !b.Lift("spiffe://x/rogue") {
		t.Fatal("lift through replica B")
	}
	if _, ok := a.Get("spiffe://x/rogue"); ok {
		t.Fatal("lifted quarantine still visible")
	}
	if b.Lift("spiffe://x/rogue") {
		t.Fatal("lifting twice must report nothing to lift")
	}
}

// maxCalls holds for the whole fleet, also when replicas race.
func TestGrantCountersAcrossReplicas(t *testing.T) {
	st := newStore(t)
	clock := fakes.Clock{T: now}
	ledgerA := &app.GrantLedger{Clock: clock, IDs: &fakes.IDGen{}, Store: st.GrantStore()}
	ledgerB := &app.GrantLedger{Clock: clock, IDs: &fakes.IDGen{}, Store: st.GrantStore()}
	g, err := ledgerA.Create(domain.Grant{Agent: "spiffe://x/a", Tools: []domain.ToolRule{{Tool: "deploy"}}, TTL: time.Hour, MaxCalls: 3}, "alice")
	if err != nil {
		t.Fatal(err)
	}
	call := domain.ToolCall{Agent: "spiffe://x/a", Server: "ci", Tool: "deploy"}
	found, ok := ledgerB.Find(domain.AgentPolicy{}, call)
	if !ok || found.ID != g.ID {
		t.Fatalf("replica B must find the runtime grant: %+v %v", found, ok)
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	claimed := 0
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			l := ledgerA
			if i%2 == 1 {
				l = ledgerB
			}
			if l.Use(context.Background(), found, call) {
				mu.Lock()
				claimed++
				mu.Unlock()
			}
		}(i)
	}
	wg.Wait()
	if claimed != 3 {
		t.Fatalf("maxCalls 3 but %d calls were claimed across replicas", claimed)
	}
	if _, ok := ledgerA.Find(domain.AgentPolicy{}, call); ok {
		t.Fatal("an exhausted grant must not cover further calls")
	}
	if _, err := ledgerA.Create(domain.Grant{Agent: "spiffe://x/a", Tools: []domain.ToolRule{{Tool: "x"}}, TTL: time.Hour}, "spiffe://x/a"); !errors.Is(err, app.ErrSelfGrant) {
		t.Fatal("self-grant must be refused with a shared store too")
	}
}

func TestGrantTTLAndExpiry(t *testing.T) {
	st := newStore(t).GrantStore()
	u := ports.GrantUse{GrantID: "g1", Agent: "a"}
	if ok, err := st.Use(context.Background(), u, 0, time.Minute, now); !ok || err != nil {
		t.Fatalf("first use: %v %v", ok, err)
	}
	if ok, _ := st.Use(context.Background(), u, 0, time.Minute, now.Add(2*time.Minute)); ok {
		t.Fatal("use after the ttl since first use must be refused")
	}
	if err := st.Create(context.Background(), domain.Grant{ID: "old", Agent: "a", Tools: []domain.ToolRule{{Tool: "t"}}, ExpiresAt: now.Add(-time.Minute)}); err != nil {
		t.Fatal(err)
	}
	if l, _ := st.List(context.Background(), now); len(l) != 0 {
		t.Fatalf("expired grants must not be listed: %+v", l)
	}
}

func TestCollect(t *testing.T) {
	st := newStore(t)
	ctx := context.Background()
	old, fresh := now.Add(-48*time.Hour), now.Add(time.Hour)
	for id, exp := range map[string]time.Time{"expired": old, "live": fresh} {
		if err := st.Create(ctx, domain.Approval{ID: id, CallHash: id, Agent: "a", Tool: "t", Status: domain.ApprovalUsed, Created: old, ExpiresAt: exp}); err != nil {
			t.Fatal(err)
		}
	}
	gs := st.GrantStore()
	_ = gs.Create(ctx, domain.Grant{ID: "gone", Agent: "a", Tools: []domain.ToolRule{{Tool: "x"}}, ExpiresAt: old})
	_ = gs.Create(ctx, domain.Grant{ID: "kept", Agent: "a", Tools: []domain.ToolRule{{Tool: "x"}}, ExpiresAt: fresh})
	for _, id := range []string{"gone", "kept", "policy/deploy"} {
		if ok, err := gs.Use(ctx, ports.GrantUse{GrantID: id, Agent: "a"}, 0, 0, old); !ok || err != nil {
			t.Fatal(err)
		}
	}
	n, err := st.Collect(ctx, now, time.Hour)
	if err != nil || n != 3 { // expired approval, expired grant, its counter
		t.Fatalf("collected %d: %v", n, err)
	}
	if _, ok, _ := st.Get(ctx, "live"); !ok {
		t.Fatal("a live approval must be kept")
	}
	if c, _, _ := gs.Uses(ctx, ports.GrantUse{GrantID: "policy/deploy", Agent: "a"}); c != 1 {
		t.Fatal("policy grant counters must never be collected (budgets would reset)")
	}
	if c, _, _ := gs.Uses(ctx, ports.GrantUse{GrantID: "kept", Agent: "a"}); c != 1 {
		t.Fatal("counters of live runtime grants must be kept")
	}
}
