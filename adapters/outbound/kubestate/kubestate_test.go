package kubestate

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	"github.com/ayege/cigua/adapters/outbound/flowstore/flowstoretest"
	"github.com/ayege/cigua/api/v1alpha1"
	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
	"github.com/ayege/cigua/core/ports/fakes"
)

func newStore(t *testing.T) *Store { return storeWith(t, interceptor.Funcs{}) }

// storeWith is a Store on a fake API server whose calls go through f.
func storeWith(t *testing.T, f interceptor.Funcs) *Store {
	t.Helper()
	s := runtime.NewScheme()
	if err := v1alpha1.AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	return &Store{Client: fake.NewClientBuilder().WithScheme(s).WithInterceptorFuncs(f).Build(), Namespace: "cigua-system"}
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
	a, err := st.Create(context.Background(), a, now, 0)
	if err != nil {
		t.Fatal(err)
	}
	first, _, _ := st.Get(context.Background(), a.ID)
	second := first
	first.Status = domain.ApprovalApproved
	if err := st.Update(context.Background(), first); err != nil {
		t.Fatal(err)
	}
	second.Status = domain.ApprovalDenied
	if err := st.Update(context.Background(), second); !errors.Is(err, ports.ErrConflict) {
		t.Fatalf("stale update must conflict: %v", err)
	}
	if err := st.Update(context.Background(), domain.Approval{ID: a.ID}); !errors.Is(err, ports.ErrConflict) {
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
	if b.Lift("spiffe://x/rogue") != nil {
		t.Fatal("lift through replica B")
	}
	if _, ok := a.Get("spiffe://x/rogue"); ok {
		t.Fatal("lifted quarantine still visible")
	}
	if b.Lift("spiffe://x/rogue") == nil {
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

// A policy grant's maxCalls holds for the agent across its sessions on the
// shared store too (ADR-0044 decision 3): one GrantUsage counter per
// (grant, agent), whatever session id the calls carry.
func TestGrantBudgetSpansSessionsOnSharedStore(t *testing.T) {
	st := newStore(t)
	clock := fakes.Clock{T: now}
	ledgerA := &app.GrantLedger{Clock: clock, IDs: &fakes.IDGen{}, Store: st.GrantStore()}
	ledgerB := &app.GrantLedger{Clock: clock, IDs: &fakes.IDGen{}, Store: st.GrantStore()}
	pol := domain.AgentPolicy{Grants: []domain.Grant{{ID: "support/refund", Tools: []domain.ToolRule{{Tool: "refund"}}, MaxCalls: 2}}}
	spend := func(l *app.GrantLedger, session string) bool {
		c := domain.ToolCall{Agent: "spiffe://x/a", Session: session, Server: "billing", Tool: "refund"}
		g, ok := l.Find(pol, c)
		return ok && l.Use(context.Background(), g, c)
	}
	if !spend(ledgerA, "s1") || !spend(ledgerB, "s2") {
		t.Fatal("two calls fit a budget of 2")
	}
	if spend(ledgerA, "s3") || spend(ledgerB, "") {
		t.Fatal("a new session id reset a policy grant's budget on the shared store")
	}
	if c, _, _ := st.GrantStore().Uses(context.Background(), ports.GrantUse{GrantID: "support/refund", Agent: "spiffe://x/a"}); c != 2 {
		t.Fatalf("one counter per (grant, agent) must hold 2 calls, has %d", c)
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
		if _, err := st.Create(ctx, domain.Approval{ID: id, CallHash: id, Agent: "a", Tool: "t", Status: domain.ApprovalUsed, Created: old, ExpiresAt: exp}, now, 0); err != nil {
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
	n, err := st.Collect(ctx, now, time.Hour, nil)
	if err != nil || n != 2 { // expired grant, its counter
		t.Fatalf("collected %d: %v", n, err)
	}
	for _, id := range []string{"expired", "live"} {
		if _, ok, _ := st.Get(ctx, id); !ok {
			t.Fatalf("Collect deleted approval %s; approvals are pruned by the use case after its retention (B86)", id)
		}
	}
	if c, _, _ := gs.Uses(ctx, ports.GrantUse{GrantID: "policy/deploy", Agent: "a"}); c != 1 {
		t.Fatal("policy grant counters must never be collected (budgets would reset)")
	}
	if c, _, _ := gs.Uses(ctx, ports.GrantUse{GrantID: "kept", Agent: "a"}); c != 1 {
		t.Fatal("counters of live runtime grants must be kept")
	}
}

// TestCollectCountersOfAnotherSession: before ADR-0044 a grant's
// counter was keyed by the call's session; since, a grant counts every
// session of the agent in one counter, or only its own session when it
// names one. A counter whose session is not its grant's (a loaded policy
// grant, or a live runtime grant) is never read again and is collected;
// counters of policy grants that are not loaded are kept, so a budget never
// resets while a replica's configuration lags.
func TestCollectCountersOfAnotherSession(t *testing.T) {
	st := newStore(t)
	ctx := context.Background()
	old, fresh := now.Add(-48*time.Hour), now.Add(time.Hour)
	gs := st.GrantStore()
	_ = gs.Create(ctx, domain.Grant{ID: "run", Agent: "a", Tools: []domain.ToolRule{{Tool: "x"}}, ExpiresAt: fresh})
	_ = gs.Create(ctx, domain.Grant{ID: "run-s", Agent: "a", Tools: []domain.ToolRule{{Tool: "x"}}, Session: "s9", ExpiresAt: fresh})
	uses := []struct {
		u    ports.GrantUse
		kept bool
	}{
		{ports.GrantUse{GrantID: "support/refund", Agent: "a"}, true},                 // the policy grant's own counter
		{ports.GrantUse{GrantID: "support/refund", Agent: "a", Session: "s1"}, false}, // from before ADR-0044
		{ports.GrantUse{GrantID: "support/task", Agent: "a", Session: "t7"}, true},    // a policy grant bound to t7
		{ports.GrantUse{GrantID: "support/task", Agent: "a", Session: "t8"}, false},   // its session changed
		{ports.GrantUse{GrantID: "removed/grant", Agent: "a", Session: "s1"}, true},   // not loaded: kept
		{ports.GrantUse{GrantID: "run", Agent: "a"}, true},                            // a live runtime grant
		{ports.GrantUse{GrantID: "run", Agent: "a", Session: "s1"}, false},            // from before ADR-0044
		{ports.GrantUse{GrantID: "run-s", Agent: "a", Session: "s9"}, true},           // a runtime grant bound to s9
	}
	for _, x := range uses {
		if ok, err := gs.Use(ctx, x.u, 0, 0, old); !ok || err != nil {
			t.Fatal(err)
		}
	}
	policy := map[string]string{"support/refund": "", "support/task": "t7"}
	n, err := st.Collect(ctx, now, time.Hour, policy)
	if err != nil || n != 3 {
		t.Fatalf("collected %d: %v", n, err)
	}
	for _, x := range uses {
		if c, _, _ := gs.Uses(ctx, x.u); (c == 1) != x.kept {
			t.Errorf("%+v: %d calls left, kept=%v", x.u, c, x.kept)
		}
	}
	// Without the loaded policy grants, every policy grant counter stays.
	st2 := newStore(t)
	if ok, err := st2.GrantStore().Use(ctx, ports.GrantUse{GrantID: "support/refund", Agent: "a", Session: "s1"}, 0, 0, old); !ok || err != nil {
		t.Fatal(err)
	}
	if n, err := st2.Collect(ctx, now, time.Hour, nil); err != nil || n != 0 {
		t.Fatalf("collected %d without policy grants: %v", n, err)
	}
}

// Quarantining again replaces the stored entry: the new reason, actor and
// expiry win, also when the old entry already expired.
func TestQuarantinePutReplacesStoredEntry(t *testing.T) {
	st := newStore(t)
	clk := &fakes.Clock{T: now}
	q := &app.Quarantines{Clock: clk, Store: st.QuarantineStore()}
	agent := "spiffe://x/ns/a/sa/bot"
	if _, err := q.Add(domain.Quarantine{Agent: agent, By: "alice", Reason: "incident 1", Until: now.Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	// Extending a timed quarantine to an indefinite one.
	if _, err := q.Add(domain.Quarantine{Agent: agent, By: "bob", Reason: "keep it"}); err != nil {
		t.Fatal(err)
	}
	clk.T = now.Add(2 * time.Minute)
	if got, ok := q.Get(agent); !ok || got.By != "bob" || got.Reason != "keep it" || !got.Until.IsZero() {
		t.Fatalf("the extension was lost: %+v quarantined=%v", got, ok)
	}
	// Shortening it again, then quarantining after that expiry.
	if _, err := q.Add(domain.Quarantine{Agent: agent, By: "bob", Reason: "short", Until: clk.T.Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	clk.T = clk.T.Add(2 * time.Minute)
	if _, ok := q.Get(agent); ok {
		t.Fatal("expired quarantine still applies")
	}
	// Put on the stored (expired) object itself, whatever the use case does with it.
	if err := st.Put(context.Background(), domain.Quarantine{Agent: agent, By: "carol", Reason: "incident 2"}); err != nil {
		t.Fatal(err)
	}
	if got, ok := q.Get(agent); !ok || got.By != "carol" || got.Reason != "incident 2" {
		t.Fatalf("quarantine after expiry reported success but the agent is released: %+v quarantined=%v", got, ok)
	}
	if l, _ := st.ListQuarantines(context.Background()); len(l) != 1 {
		t.Fatalf("one object per agent, got %+v", l)
	}
}

// A re-quarantine lists the time of the latest quarantine, not the time the
// object was first created.
func TestQuarantineSinceIsTheLatestPut(t *testing.T) {
	st := newStore(t)
	clk := &fakes.Clock{T: now}
	q := &app.Quarantines{Clock: clk, Store: st.QuarantineStore()}
	agent := "spiffe://x/ns/a/sa/bot"
	if _, err := q.Add(domain.Quarantine{Agent: agent, By: "alice", Reason: "incident 1"}); err != nil {
		t.Fatal(err)
	}
	if got, _ := q.Get(agent); !got.Since.Equal(now) {
		t.Fatalf("since %v, want %v", got.Since, now)
	}
	clk.T = now.Add(time.Hour)
	if _, err := q.Add(domain.Quarantine{Agent: agent, By: "bob", Reason: "incident 2"}); err != nil {
		t.Fatal(err)
	}
	if got, _ := q.Get(agent); !got.Since.Equal(clk.T) || got.By != "bob" {
		t.Fatalf("after a re-quarantine: since %v by %s, want %v by bob", got.Since, got.By, clk.T)
	}
}

// Another replica changing the entry between the read and the update is
// retried against the fresh object, never reported as done.
func TestQuarantinePutRetriesOnConflict(t *testing.T) {
	conflicts := 1
	st := storeWith(t, interceptor.Funcs{
		Update: func(ctx context.Context, c client.WithWatch, o client.Object, opts ...client.UpdateOption) error {
			if conflicts > 0 {
				conflicts--
				return apierrors.NewConflict(schema.GroupResource{Group: "cigua.dev", Resource: "agentquarantines"}, o.GetName(), errors.New("stale"))
			}
			return c.Update(ctx, o, opts...)
		}})
	ctx := context.Background()
	if err := st.Put(ctx, domain.Quarantine{Agent: "spiffe://x/a", By: "alice", Reason: "first", Until: now.Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	if err := st.Put(ctx, domain.Quarantine{Agent: "spiffe://x/a", By: "bob", Reason: "second"}); err != nil {
		t.Fatal(err)
	}
	l, err := st.ListQuarantines(ctx)
	if err != nil || len(l) != 1 || l[0].By != "bob" || l[0].Reason != "second" || !l[0].Until.IsZero() {
		t.Fatalf("after a conflict the new entry must win: %+v %v", l, err)
	}
	conflicts = 100
	if err := st.Put(ctx, domain.Quarantine{Agent: "spiffe://x/a", By: "carol", Reason: "third"}); !errors.Is(err, ports.ErrConflict) {
		t.Fatalf("a quarantine that could not be stored must not report success: %v", err)
	}
}

// Create stores a quarantine only when the agent has no live entry:
// a live one, from Put or Create, stays as it is (ports.ErrExists), an
// expired one is replaced, and a conflict on the replace is retried.
func TestQuarantineCreateKeepsALiveEntry(t *testing.T) {
	conflicts := 0
	st := storeWith(t, interceptor.Funcs{
		Update: func(ctx context.Context, c client.WithWatch, o client.Object, opts ...client.UpdateOption) error {
			if conflicts > 0 {
				conflicts--
				return apierrors.NewConflict(schema.GroupResource{Group: "cigua.dev", Resource: "agentquarantines"}, o.GetName(), errors.New("stale"))
			}
			return c.Update(ctx, o, opts...)
		}})
	ctx := context.Background()
	qs := st.QuarantineStore()
	agent := "spiffe://x/a"
	stored := func() domain.Quarantine {
		l, err := st.ListQuarantines(ctx)
		if err != nil || len(l) != 1 {
			t.Fatalf("want one entry: %+v %v", l, err)
		}
		return l[0]
	}
	if err := qs.Create(ctx, domain.Quarantine{Agent: agent, By: "playbook p", Reason: "first", Since: now, Until: now.Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	if err := qs.Put(ctx, domain.Quarantine{Agent: agent, By: "alice", Reason: "hijacked", Since: now}); err != nil {
		t.Fatal(err)
	}
	if err := qs.Create(ctx, domain.Quarantine{Agent: agent, By: "playbook p", Reason: "again", Since: now.Add(time.Hour), Until: now.Add(2 * time.Hour)}); !errors.Is(err, ports.ErrExists) {
		t.Fatalf("Create over a live entry: %v, want ErrExists", err)
	}
	if q := stored(); q.By != "alice" || !q.Until.IsZero() {
		t.Fatalf("the live entry was replaced: %+v", q)
	}
	if err := qs.Put(ctx, domain.Quarantine{Agent: agent, By: "alice", Reason: "short", Since: now, Until: now.Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	conflicts = 1
	if err := qs.Create(ctx, domain.Quarantine{Agent: agent, By: "playbook p", Reason: "after expiry", Since: now.Add(time.Hour), Until: now.Add(2 * time.Hour)}); err != nil {
		t.Fatalf("Create over an expired entry: %v", err)
	}
	if q := stored(); q.By != "playbook p" || q.Reason != "after expiry" {
		t.Fatalf("the expired entry was not replaced: %+v", q)
	}
}

type decisions struct{ events []domain.DecisionEvent }

func (d *decisions) PublishDecisions(_ context.Context, es ...domain.DecisionEvent) error {
	d.events = append(d.events, es...)
	return nil
}

// An expired runtime quarantine is released for the whole fleet: one release
// event, the object deleted, and the agent can be quarantined again. A
// hand-made one gets one release event too and stays for its owner.
func TestExpiredQuarantineIsReleasedAndDeleted(t *testing.T) {
	st := newStore(t)
	clk := &fakes.Clock{T: now}
	sink := &decisions{}
	log := &app.DecisionLog{Publisher: sink, Clock: clk, IDs: &fakes.IDGen{}}
	a := &app.Quarantines{Clock: clk, Store: st.QuarantineStore(), Decisions: log}
	b := &app.Quarantines{Clock: clk, Store: st.QuarantineStore(), Decisions: log}
	agent := "spiffe://x/ns/a/sa/bot"
	if _, err := a.Add(domain.Quarantine{Agent: agent, By: "alice", Reason: "incident 1", Until: now.Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	byHand := &v1alpha1.AgentQuarantine{ObjectMeta: metav1.ObjectMeta{Name: "by-hand", Namespace: st.Namespace},
		Spec: v1alpha1.AgentQuarantineSpec{Agent: "spiffe://x/byhand", Reason: "manual", Until: now.Add(time.Minute).Format(time.RFC3339)}}
	if err := st.Client.Create(context.Background(), byHand); err != nil {
		t.Fatal(err)
	}
	clk.T = now.Add(2 * time.Minute)
	for range 3 {
		for _, q := range []*app.Quarantines{a, b} {
			if _, ok := q.Get(agent); ok {
				t.Fatal("expired quarantine still applies")
			}
			q.Wait()
		}
	}
	released := map[string]int{}
	for _, e := range sink.events {
		if e.Kind == domain.KindReleased {
			released[e.Agent]++
		}
	}
	if released[agent] != 1 || released[byHand.Spec.Agent] != 1 {
		t.Fatalf("want one release event for each expiry, got %v: %+v", released, sink.events)
	}
	if left, _ := st.ListQuarantines(context.Background()); len(left) != 0 {
		t.Fatalf("expired AgentQuarantine listed: %+v", left)
	}
	if err := st.Client.Get(context.Background(), client.ObjectKeyFromObject(byHand), &v1alpha1.AgentQuarantine{}); err != nil {
		t.Fatalf("the hand-made AgentQuarantine must stay for its owner: %v", err)
	}
	if _, err := b.Add(domain.Quarantine{Agent: agent, By: "bob", Reason: "incident 2"}); err != nil {
		t.Fatal(err)
	}
	if got, ok := a.Get(agent); !ok || got.By != "bob" {
		t.Fatalf("quarantine after an expiry: %+v %v", got, ok)
	}
}

// Expire deletes only an expired entry the guard wrote: never a renewed one,
// never a resource made by hand (a test below marks that one).
func TestExpireKeepsLiveAndHandMadeQuarantines(t *testing.T) {
	st := newStore(t)
	ctx := context.Background()
	agent := "spiffe://x/a"
	later := now.Add(2 * time.Minute)
	if err := st.Put(ctx, domain.Quarantine{Agent: agent, By: "alice", Reason: "r", Until: now.Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	if ok, err := st.Expire(ctx, agent, now); ok || err != nil {
		t.Fatalf("a live quarantine must not be expired: %v %v", ok, err)
	}
	// Renewed after a replica saw it expired.
	if err := st.Put(ctx, domain.Quarantine{Agent: agent, By: "bob", Reason: "renewed"}); err != nil {
		t.Fatal(err)
	}
	if ok, err := st.Expire(ctx, agent, later); ok || err != nil {
		t.Fatalf("a renewed quarantine must not be expired: %v %v", ok, err)
	}
	byHand := &v1alpha1.AgentQuarantine{ObjectMeta: metav1.ObjectMeta{Name: "by-hand", Namespace: st.Namespace},
		Spec: v1alpha1.AgentQuarantineSpec{Agent: "spiffe://x/b", Reason: "manual", Until: now.Add(time.Minute).Format(time.RFC3339)}}
	if err := st.Client.Create(ctx, byHand); err != nil {
		t.Fatal(err)
	}
	l, err := st.ListQuarantines(ctx)
	if err != nil || len(l) != 2 {
		t.Fatalf("both entries must be kept: %+v %v", l, err)
	}
	for _, q := range l {
		if want := map[string]string{agent: "api", "spiffe://x/b": "crd"}[q.Agent]; q.Source != want {
			t.Errorf("%s: source %q, want %q", q.Agent, q.Source, want)
		}
	}
	if err := st.Put(ctx, domain.Quarantine{Agent: agent, By: "bob", Reason: "short", Until: now.Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	if ok, err := st.Expire(ctx, agent, later); !ok || err != nil {
		t.Fatalf("expire: %v %v", ok, err)
	}
	if ok, err := st.Expire(ctx, agent, later); ok || err != nil {
		t.Fatalf("only one replica expires an entry: %v %v", ok, err)
	}
}

// The end of a hand-made AgentQuarantine is recorded by one replica: Expire
// marks the resource with the end it reached, keeps it for its owner, and
// List leaves it out until its owner sets another until.
func TestExpireMarksHandMadeQuarantine(t *testing.T) {
	st := newStore(t)
	ctx := context.Background()
	agent := "spiffe://x/b"
	until := now.Add(time.Minute).Format(time.RFC3339)
	byHand := &v1alpha1.AgentQuarantine{ObjectMeta: metav1.ObjectMeta{Name: "by-hand", Namespace: st.Namespace},
		Spec: v1alpha1.AgentQuarantineSpec{Agent: agent, Reason: "manual", Until: until}}
	if err := st.Client.Create(ctx, byHand); err != nil {
		t.Fatal(err)
	}
	if ok, err := st.Expire(ctx, agent, now); ok || err != nil {
		t.Fatalf("a live quarantine must not be ended: %v %v", ok, err)
	}
	later := now.Add(2 * time.Minute)
	if ok, err := st.Expire(ctx, agent, later); !ok || err != nil {
		t.Fatalf("expire: %v %v", ok, err)
	}
	if ok, err := st.Expire(ctx, agent, later); ok || err != nil {
		t.Fatalf("only one replica ends a quarantine: %v %v", ok, err)
	}
	var got v1alpha1.AgentQuarantine
	if err := st.Client.Get(ctx, client.ObjectKeyFromObject(byHand), &got); err != nil {
		t.Fatalf("a hand-made resource must not be deleted by the guard: %v", err)
	}
	if got.Spec != byHand.Spec {
		t.Fatalf("the guard changed the owner's spec: %+v", got.Spec)
	}
	if l, err := st.ListQuarantines(ctx); err != nil || len(l) != 0 {
		t.Fatalf("an ended hand-made quarantine is not listed: %+v %v", l, err)
	}
	// Its owner extends it: listed and live again, ended again later.
	got.Spec.Until = now.Add(10 * time.Minute).Format(time.RFC3339)
	if err := st.Client.Update(ctx, &got); err != nil {
		t.Fatal(err)
	}
	if l, err := st.ListQuarantines(ctx); err != nil || len(l) != 1 || l[0].Source != "crd" {
		t.Fatalf("a renewed hand-made quarantine is listed: %+v %v", l, err)
	}
	if ok, err := st.Expire(ctx, agent, now.Add(11*time.Minute)); !ok || err != nil {
		t.Fatalf("expire after renewal: %v %v", ok, err)
	}
}

// The session of a session-bound approval survives the shared store.
func TestApprovalSessionRoundTrip(t *testing.T) {
	now := time.Unix(1000, 0).UTC()
	in := domain.Approval{ID: "a1", CallHash: "h", Agent: "spiffe://a/bot", Tool: "send_money", Session: "task-7",
		Status: domain.ApprovalPending, Created: now, ExpiresAt: now.Add(time.Hour)}
	tr, err := fromApproval(in, "ns")
	if err != nil {
		t.Fatal(err)
	}
	if out := toApproval(tr); out.Session != "task-7" || tr.Spec.Session != "task-7" {
		t.Fatalf("session lost: spec %q, back %q", tr.Spec.Session, out.Session)
	}
}

// Who the key holder says decided survives the shared store, in an
// annotation so an older CRD cannot prune it.
func TestApprovalDecidedByRoundTrip(t *testing.T) {
	st, ctx := newStore(t), context.Background()
	now := time.Unix(1000, 0).UTC()
	in, err := st.Create(ctx, domain.Approval{ID: "a1", CallHash: "h", Agent: "spiffe://a/bot", Tool: "send_money",
		Status: domain.ApprovalPending, Created: now, ExpiresAt: now.Add(time.Hour)}, now, 10)
	if err != nil {
		t.Fatal(err)
	}
	if got, _, _ := st.Get(ctx, in.ID); got.DecidedBy != "" {
		t.Fatalf("an undecided approval names %q", got.DecidedBy)
	}
	in.Status, in.Approver, in.DecidedBy, in.Decided = domain.ApprovalApproved, "console", "alice", now
	if err := st.Update(ctx, in); err != nil {
		t.Fatal(err)
	}
	got, _, err := st.Get(ctx, in.ID)
	if err != nil || got.DecidedBy != "alice" || got.Approver != "console" {
		t.Fatalf("Get = %+v %v", got, err)
	}
}

// listings records the label selectors of the ToolApproval lists a client
// serves, so a test can tell a per-agent read from a full one.
func listings(t *testing.T) (*Store, *[]string) {
	t.Helper()
	var selectors []string
	st := storeWith(t, interceptor.Funcs{
		List: func(ctx context.Context, c client.WithWatch, l client.ObjectList, opts ...client.ListOption) error {
			if _, ok := l.(*v1alpha1.ToolApprovalList); ok {
				lo := (&client.ListOptions{}).ApplyOptions(opts)
				sel := ""
				if lo.LabelSelector != nil {
					sel = lo.LabelSelector.String()
				}
				selectors = append(selectors, sel)
			}
			return c.List(ctx, l, opts...)
		}})
	return st, &selectors
}

// The shared store filters approvals in place and removes finished ones:
// one agent's approvals are read by label, not by loading every
// ToolApproval, and the use case's retention deletes the resources.
func TestApprovalSelectAndPruneOnSharedStore(t *testing.T) {
	st, selectors := listings(t)
	var store ports.ApprovalStore = st
	if _, ok := store.(ports.ApprovalSelector); !ok {
		t.Fatal("kubestate.Store does not filter approvals in place (ports.ApprovalSelector)")
	}
	if _, ok := store.(ports.ApprovalPruner); !ok {
		t.Fatal("kubestate.Store does not remove finished approvals (ports.ApprovalPruner)")
	}
	ctx := context.Background()
	clock := &fakes.Clock{T: now}
	uc := &app.ApproveToolCalls{Store: st, Clock: clock, IDs: &fakes.IDGen{}, TTL: time.Hour, Retention: 2 * time.Hour}
	call := func(agent, order string) domain.ToolCall {
		return domain.ToolCall{Agent: agent, Server: "billing", Tool: "refund", Arguments: map[string]any{"order": order}}
	}
	bot, err := uc.Request(ctx, call("spiffe://x/bot", "o1"), "refund needs approval")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := uc.Request(ctx, call("spiffe://x/other", "o1"), "refund needs approval"); err != nil {
		t.Fatal(err)
	}
	*selectors = nil
	got, err := st.Select(ctx, domain.ApprovalQuery{Agent: "spiffe://x/bot", Status: domain.ApprovalPending, Now: now})
	if err != nil || len(got) != 1 || got[0].ID != bot.ID {
		t.Fatalf("Select one agent = %+v %v, want only %s", got, err, bot.ID)
	}
	if len(*selectors) != 1 || !strings.Contains((*selectors)[0], labelAgent+"=") {
		t.Fatalf("one agent's approvals were listed with selectors %q, want the agent label", *selectors)
	}

	if _, err := uc.Decide(ctx, bot.ID, false, "alice", "wrong order"); err != nil {
		t.Fatal(err)
	}
	clock.T = now.Add(2*time.Hour + time.Minute) // the denial is past retention; the other expired 1h ago
	if _, err := uc.List(ctx, "", ""); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := st.Get(ctx, bot.ID); ok {
		t.Fatal("a denied approval past retention is still stored")
	}
	if left, _ := st.List(ctx, ""); len(left) != 1 || left[0].Agent != "spiffe://x/other" {
		t.Fatalf("stored after the prune: %+v, want the approval that expired within retention", left)
	}
}

// racing returns a store whose next ToolApproval create is preceded by
// racer's, as if another replica created it between the checks and the
// write.
func racing(t *testing.T, racer *domain.Approval) *Store {
	t.Helper()
	return storeWith(t, interceptor.Funcs{
		Create: func(ctx context.Context, c client.WithWatch, o client.Object, opts ...client.CreateOption) error {
			if r := racer; r != nil {
				racer = nil
				first, err := fromApproval(*r, o.GetNamespace())
				if err != nil {
					return err
				}
				if err := c.Create(ctx, first); err != nil {
					return err
				}
			}
			return c.Create(ctx, o, opts...)
		}})
}

func pendingApproval(id, hash string, created time.Time) domain.Approval {
	return domain.Approval{ID: id, CallHash: hash, Agent: "spiffe://x/bot", Tool: "refund", Status: domain.ApprovalPending,
		Created: created, ExpiresAt: now.Add(time.Hour)}
}

// A request that another replica raced past the cap, or to the same call
// under another name (written by an older guard, or after a prune removed
// the call's newest approval), withdraws its own ToolApproval after
// creating it.
func TestApprovalCreateWithdrawsWhenAReplicaRacedIt(t *testing.T) {
	ctx := context.Background()
	t.Run("over the cap", func(t *testing.T) {
		other := pendingApproval("other", "h-other", now)
		st := racing(t, &other)
		if _, err := st.Create(ctx, pendingApproval("mine", "h-mine", now), now, 1); !errors.Is(err, ports.ErrLimit) {
			t.Fatalf("create = %v, want ErrLimit", err)
		}
		if left, _ := st.List(ctx, ""); len(left) != 1 || left[0].ID != "other" {
			t.Fatalf("stored %+v, want only the racer's approval", left)
		}
	})
	t.Run("the same call", func(t *testing.T) {
		older := pendingApproval("older", "h", now.Add(-time.Minute))
		st := racing(t, &older)
		got, err := st.Create(ctx, pendingApproval("mine", "h", now), now, 10)
		if !errors.Is(err, ports.ErrExists) || got.ID != "older" {
			t.Fatalf("create = %+v %v, want the older approval with ErrExists", got, err)
		}
		if left, _ := st.List(ctx, ""); len(left) != 1 || left[0].ID != "older" {
			t.Fatalf("stored %+v, want only the older approval", left)
		}
	})
	t.Run("a newer request for the same call", func(t *testing.T) {
		newer := pendingApproval("newer", "h", now.Add(time.Minute))
		st := racing(t, &newer)
		if got, err := st.Create(ctx, pendingApproval("mine", "h", now), now, 10); err != nil || got.ID == "newer" {
			t.Fatalf("create = %+v %v, want mine kept (the newer request withdraws)", got, err)
		}
	})
}

// A request is named after its call and the call's requests so far, so the
// API server creates one of two identical requests; a name taken by a
// finished approval or by another call moves to the next.
func TestApprovalRequestNames(t *testing.T) {
	ctx := context.Background()
	prefix, _ := requestNames("h", nil)
	used := pendingApproval(prefix+"0", "h", now.Add(-time.Minute))
	used.Status = domain.ApprovalUsed
	for _, tc := range []struct {
		name    string
		stored  *domain.Approval // stored before the request lists
		racer   *domain.Approval // created between the listing and the create
		want    string
		wantErr error
	}{
		{name: "first request", want: prefix + "0"},
		{name: "after a finished request", stored: &used, want: prefix + "1"},
		{name: "taken by a request that finished since the listing", racer: &used, want: prefix + "1"},
		{name: "taken by an identical request", racer: new(pendingApproval(prefix+"0", "h", now)), want: prefix + "0", wantErr: ports.ErrExists},
		{name: "taken by another call", racer: new(pendingApproval(prefix+"0", "h-other", now)), want: prefix + "1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := racing(t, tc.racer)
			if tc.stored != nil {
				if _, err := st.create(ctx, *tc.stored); err != nil {
					t.Fatal(err)
				}
			}
			got, err := st.Create(ctx, pendingApproval("from-the-id-generator", "h", now), now, 10)
			if !errors.Is(err, tc.wantErr) || got.ID != tc.want {
				t.Fatalf("create = %s %v, want %s %v", got.ID, err, tc.want, tc.wantErr)
			}
		})
	}
}

// A refused request withdraws its ToolApproval also when its context ended
// before the second check: the client left, and the cap must not keep the
// orphan until it expires.
func TestApprovalWithdrawalOutlivesTheRequest(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ended := func(ctx context.Context) error { return ctx.Err() }
	st := storeWith(t, interceptor.Funcs{
		Create: func(ctx context.Context, c client.WithWatch, o client.Object, opts ...client.CreateOption) error {
			err := c.Create(ctx, o, opts...)
			cancel()
			return err
		},
		List: func(ctx context.Context, c client.WithWatch, l client.ObjectList, opts ...client.ListOption) error {
			if err := ended(ctx); err != nil {
				return err
			}
			return c.List(ctx, l, opts...)
		},
		Delete: func(ctx context.Context, c client.WithWatch, o client.Object, opts ...client.DeleteOption) error {
			if err := ended(ctx); err != nil {
				return err
			}
			return c.Delete(ctx, o, opts...)
		}})
	if _, err := st.Create(ctx, pendingApproval("mine", "h", now), now, 10); !errors.Is(err, context.Canceled) {
		t.Fatalf("create = %v, want the ended context", err)
	}
	if left, _ := st.List(context.Background(), ""); len(left) != 0 {
		t.Fatalf("stored %+v after the request ended, want it withdrawn", left)
	}
}

// Two identical first calls on two replicas keep one pending approval, also
// when the request that began first is the slower one: the other created
// and read back before it created, and it ranks first by its clock.
func TestIdenticalFirstCallsOnTwoReplicasKeepOneApproval(t *testing.T) {
	ctx := context.Background()
	call := domain.ToolCall{Agent: "spiffe://x/bot", Server: "billing", Tool: "refund", Arguments: map[string]any{"order": "o1"}}
	var faster *app.ApproveToolCalls
	var other domain.Approval
	raced := false
	st := storeWith(t, interceptor.Funcs{
		Create: func(ctx context.Context, c client.WithWatch, o client.Object, opts ...client.CreateOption) error {
			if _, ok := o.(*v1alpha1.ToolApproval); ok && !raced {
				raced = true
				var err error
				if other, err = faster.Request(ctx, call, "refund needs approval"); err != nil {
					return err
				}
			}
			return c.Create(ctx, o, opts...)
		}})
	ids := &fakes.IDGen{}
	slower := &app.ApproveToolCalls{Store: st, Clock: fakes.Clock{T: now}, IDs: ids}
	faster = &app.ApproveToolCalls{Store: &Store{Client: st.Client, Namespace: st.Namespace},
		Clock: fakes.Clock{T: now.Add(time.Second)}, IDs: ids}
	mine, err := slower.Request(ctx, call, "refund needs approval")
	if err != nil {
		t.Fatal(err)
	}
	if l, _ := st.List(ctx, domain.ApprovalPending); len(l) != 1 || mine.ID != other.ID {
		t.Fatalf("two identical first calls left %d pending approvals (%s and %s), want one shared", len(l), mine.ID, other.ID)
	}
}

// Replicas racing requests of one agent never leave more pending approvals
// than the cap. Racing requests at the cap may all be refused.
func TestApprovalCapHoldsAcrossReplicas(t *testing.T) {
	const parallel, limit = 12, 3
	ctx := context.Background()
	st := newStore(t)
	ids := &fakes.IDGen{}
	replicas := []*app.ApproveToolCalls{
		{Store: st, Clock: fakes.Clock{T: now}, IDs: ids, MaxPending: limit},
		{Store: st, Clock: fakes.Clock{T: now}, IDs: ids, MaxPending: limit},
	}
	var wg sync.WaitGroup
	for i := 0; i < parallel; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			call := domain.ToolCall{Agent: "spiffe://x/bot", Server: "billing", Tool: "refund", Arguments: map[string]any{"order": fmt.Sprintf("o%d", i)}}
			if _, err := replicas[i%2].Request(ctx, call, "refund needs approval"); err != nil && !errors.Is(err, app.ErrApprovalLimit) {
				t.Errorf("request: %v", err)
			}
		}()
	}
	wg.Wait()
	if l, _ := st.List(ctx, domain.ApprovalPending); len(l) > limit {
		t.Fatalf("racing replicas left %d pending approvals, over the cap of %d", len(l), limit)
	}
}

// A ToolApproval written before the agent label existed counts toward
// its agent's cap once the guard has labelled it at start; one updated
// meanwhile is left to the write that won.
func TestApprovalsWithoutTheAgentLabelAreLabelledAtStart(t *testing.T) {
	ctx := context.Background()
	raced := true
	st := storeWith(t, interceptor.Funcs{
		Update: func(ctx context.Context, c client.WithWatch, o client.Object, opts ...client.UpdateOption) error {
			if o.GetName() == "approval-raced" && raced {
				raced = false
				return apierrors.NewConflict(schema.GroupResource{Resource: "toolapprovals"}, o.GetName(), errors.New("updated meanwhile"))
			}
			return c.Update(ctx, o, opts...)
		}})
	old := pendingApproval("approval-old", "h-old", now)
	t1, err := fromApproval(old, st.Namespace)
	if err != nil {
		t.Fatal(err)
	}
	delete(t1.Labels, labelAgent) // as an older guard wrote it
	other, racedOne := t1.DeepCopy(), t1.DeepCopy()
	other.Name, other.Spec.Agent = "approval-other", "spiffe://x/other"
	racedOne.Name, racedOne.Spec.Agent = "approval-raced", "spiffe://x/raced"
	for _, o := range []client.Object{t1, other, racedOne} {
		if err := st.Client.Create(ctx, o); err != nil {
			t.Fatal(err)
		}
	}
	uc := &app.ApproveToolCalls{Store: st, Clock: fakes.Clock{T: now}, IDs: &fakes.IDGen{}, MaxPending: 1}
	call := domain.ToolCall{Agent: old.Agent, Server: "billing", Tool: "refund", Arguments: map[string]any{"order": "o2"}}
	n, err := st.LabelApprovals(ctx)
	if err != nil || n != 2 {
		t.Fatalf("labelled %d, %v; want both approvals without the label", n, err)
	}
	if _, err := uc.Request(ctx, call, "refund needs approval"); !errors.Is(err, app.ErrApprovalLimit) {
		t.Fatalf("an approval from before the label must count toward the cap: %v", err)
	}
	if got, err := st.Select(ctx, domain.ApprovalQuery{Agent: "spiffe://x/other"}); err != nil || len(got) != 1 || got[0].ID != other.Name {
		t.Fatalf("each approval is labelled with its own agent: %+v %v", got, err)
	}
	if n, err := st.LabelApprovals(ctx); err != nil || n != 1 {
		t.Fatalf("a second start labelled %d, %v; want only the one a conflict skipped", n, err)
	}
}

// marksStore is a Store on a fake API server that holds the policy marks
// ConfigMap, as the chart creates it.
func marksStore(t *testing.T, f interceptor.Funcs, objs ...client.Object) *Store {
	t.Helper()
	s := runtime.NewScheme()
	if err := v1alpha1.AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	if err := corev1.AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	return &Store{Client: fake.NewClientBuilder().WithScheme(s).WithObjects(objs...).WithInterceptorFuncs(f).Build(), Namespace: "cigua-system"}
}

func marksConfigMap(data map[string]string) *corev1.ConfigMap {
	return &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: PolicyMarksName, Namespace: "cigua-system"}, Data: data}
}

func TestPolicyMarksContract(t *testing.T) {
	flowstoretest.PolicyMarks(t, func() (a, b ports.PolicyMarkStore) {
		st := marksStore(t, interceptor.Funcs{}, marksConfigMap(nil))
		return st.PolicyMarkStore(), st.PolicyMarkStore()
	})
}

// A missing ConfigMap, an unreadable value and an API error are errors,
// never "no marks": the guard loads no bundle it cannot prove is not a
// rollback. A raise that conflicts is retried against the fresh value and
// never lowers what a concurrent raise wrote.
func TestPolicyMarksFailClosed(t *testing.T) {
	ctx := context.Background()
	const dir = "/etc/cigua/policy"
	t.Run("no ConfigMap", func(t *testing.T) {
		m := marksStore(t, interceptor.Funcs{}).PolicyMarkStore()
		if _, err := m.Marks(ctx, []string{dir}); !errors.Is(err, ErrPolicyMarksMissing) {
			t.Fatalf("Marks without the ConfigMap: %v", err)
		}
		if _, err := m.Raise(ctx, dir, now); !errors.Is(err, ErrPolicyMarksMissing) {
			t.Fatalf("Raise without the ConfigMap: %v", err)
		}
	})
	t.Run("an unreadable value", func(t *testing.T) {
		for name, v := range map[string]string{"not a time": "yesterday " + dir, "another path": now.Format(time.RFC3339Nano) + " /other", "no path": now.Format(time.RFC3339Nano)} {
			m := marksStore(t, interceptor.Funcs{}, marksConfigMap(map[string]string{markKey(dir): v})).PolicyMarkStore()
			if _, err := m.Marks(ctx, []string{dir}); err == nil {
				t.Errorf("%s: Marks returned no error", name)
			}
			if _, err := m.Raise(ctx, dir, now.Add(time.Hour)); err == nil {
				t.Errorf("%s: Raise over it returned no error, and would have replaced the mark", name)
			}
		}
	})
	t.Run("the API server fails", func(t *testing.T) {
		boom := errors.New("api down")
		m := marksStore(t, interceptor.Funcs{Get: func(context.Context, client.WithWatch, client.ObjectKey, client.Object, ...client.GetOption) error {
			return boom
		}}).PolicyMarkStore()
		if _, err := m.Marks(ctx, []string{dir}); !errors.Is(err, boom) {
			t.Fatalf("Marks: %v", err)
		}
	})
	t.Run("a conflict is retried and never lowers", func(t *testing.T) {
		st := marksStore(t, interceptor.Funcs{}, marksConfigMap(nil))
		conflicts := 0
		// Another pod raises the mark between this one's read and its update.
		other := st.PolicyMarkStore()
		st.Client = interceptor.NewClient(st.Client.(client.WithWatch), interceptor.Funcs{Update: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
			if conflicts == 0 {
				conflicts++
				if _, err := other.Raise(ctx, dir, now.Add(2*time.Hour)); err != nil {
					t.Error(err)
				}
			}
			return c.Update(ctx, obj, opts...)
		}})
		got, err := st.PolicyMarkStore().Raise(ctx, dir, now.Add(time.Hour))
		if err != nil || !got.Equal(now.Add(2*time.Hour)) {
			t.Fatalf("Raise after a conflict: %v %v, want the concurrent mark %v", got, err, now.Add(2*time.Hour))
		}
	})
}
