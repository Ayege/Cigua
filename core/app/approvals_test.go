package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
	"github.com/ayege/cigua/core/ports/fakes"
)

func TestApprovalLifecycle(t *testing.T) {
	clock := &fakes.Clock{T: t0}
	uc := &ApproveToolCalls{Store: &fakes.Approvals{}, Clock: clock, IDs: &fakes.IDGen{}, TTL: time.Hour}
	ctx := context.Background()
	call := domain.ToolCall{Agent: "spiffe://a/bot", Server: "payments", Tool: "refund", Arguments: map[string]any{"amount": 50, "order": "o1"}}
	same := domain.ToolCall{Agent: "spiffe://a/bot", Server: "payments", Tool: "refund", Arguments: map[string]any{"order": "o1", "amount": 50}}
	other := domain.ToolCall{Agent: "spiffe://a/bot", Server: "payments", Tool: "refund", Arguments: map[string]any{"amount": 5000, "order": "o1"}}

	if ok, _, _ := uc.Consume(ctx, call); ok {
		t.Fatal("no approval yet")
	}
	a, err := uc.Request(ctx, call, "refund needs approval")
	if err != nil || a.Status != domain.ApprovalPending {
		t.Fatalf("request: %+v %v", a, err)
	}
	if b, _ := uc.Request(ctx, same, ""); b.ID != a.ID {
		t.Fatal("identical call (different key order) must reuse the pending approval")
	}
	if _, err := uc.Decide(ctx, a.ID, true, "spiffe://a/bot", ""); err == nil {
		t.Fatal("an agent must not approve its own action")
	}
	if _, err := uc.Decide(ctx, a.ID, true, "alice", "ok"); err != nil {
		t.Fatal(err)
	}
	if _, err := uc.Decide(ctx, a.ID, false, "bob", ""); !errors.Is(err, ErrApprovalNotPending) {
		t.Fatal("decided approvals are final")
	}
	if ok, _, _ := uc.Consume(ctx, other); ok {
		t.Fatal("approval must not cover a call with different arguments")
	}
	if ok, id, _ := uc.Consume(ctx, same); !ok || id != a.ID {
		t.Fatal("approved call must pass once")
	}
	if ok, _, _ := uc.Consume(ctx, same); ok {
		t.Fatal("approval must be single-use")
	}
	// Expiry.
	b, _ := uc.Request(ctx, other, "")
	_, _ = uc.Decide(ctx, b.ID, true, "alice", "")
	clock.T = t0.Add(2 * time.Hour)
	if ok, _, _ := uc.Consume(ctx, other); ok {
		t.Fatal("expired approval must not pass")
	}
}

func TestApprovalExpiry(t *testing.T) {
	clock := &fakes.Clock{T: t0}
	uc := &ApproveToolCalls{Store: &fakes.Approvals{}, Clock: clock, IDs: &fakes.IDGen{}, TTL: time.Hour}
	ctx := context.Background()
	call := domain.ToolCall{Agent: "spiffe://a/bot", Server: "payments", Tool: "refund", Arguments: map[string]any{"order": "o1"}}
	stale, _ := uc.Request(ctx, call, "refund needs approval")
	clock.T = t0.Add(2 * time.Hour)

	if _, err := uc.Decide(ctx, stale.ID, true, "alice", ""); !errors.Is(err, ErrApprovalExpired) {
		t.Fatalf("deciding an expired approval = %v, want ErrApprovalExpired", err)
	}
	if got, _, _ := uc.Store.Get(ctx, stale.ID); got.Status != domain.ApprovalPending || got.Approver != "" {
		t.Fatalf("a refused decision must not change the stored approval: %+v", got)
	}
	fresh, _ := uc.Request(ctx, call, "refund needs approval")
	if fresh.ID == stale.ID {
		t.Fatal("an expired request must not be reused")
	}
	for st, want := range map[domain.ApprovalStatus][]string{
		domain.ApprovalPending: {fresh.ID},
		domain.ApprovalExpired: {stale.ID},
		"":                     {stale.ID, fresh.ID},
	} {
		as, err := uc.List(ctx, st, "")
		if err != nil {
			t.Fatal(err)
		}
		var ids []string
		for _, a := range as {
			ids = append(ids, a.ID)
			if st != "" && a.Status != st {
				t.Errorf("List(%q) returned %s with status %s", st, a.ID, a.Status)
			}
		}
		if strings.Join(ids, ",") != strings.Join(want, ",") {
			t.Errorf("List(%q) = %v, want %v", st, ids, want)
		}
	}
}

// interleaved runs beforeUpdate ahead of each Update, to interleave another
// writer, and counts the updates. The compare-and-swap is the fake's.
type interleaved struct {
	fakes.Approvals
	updates      int
	beforeUpdate func()
}

func (s *interleaved) Update(ctx context.Context, a domain.Approval) error {
	s.updates++
	if s.beforeUpdate != nil {
		s.beforeUpdate()
	}
	return s.Approvals.Update(ctx, a)
}

// touch rewrites an approval unchanged, as an unrelated writer would.
func (s *interleaved) touch(id string) {
	a, _, _ := s.Get(context.Background(), id)
	_ = s.Approvals.Update(context.Background(), a)
}

// once runs f ahead of the next Update only.
func (s *interleaved) once(f func()) {
	s.beforeUpdate = func() { s.beforeUpdate = nil; f() }
}

func TestApprovalTransitionsSurviveStoreConflicts(t *testing.T) {
	ctx := context.Background()
	call := domain.ToolCall{Agent: "spiffe://a/bot", Server: "payments", Tool: "refund", Arguments: map[string]any{"order": "o1"}}
	setup := func(t *testing.T) (*ApproveToolCalls, *interleaved, string) {
		st := &interleaved{}
		uc := &ApproveToolCalls{Store: st, Clock: &fakes.Clock{T: t0}, IDs: &fakes.IDGen{}, TTL: time.Hour}
		a, err := uc.Request(ctx, call, "refund needs approval")
		if err != nil {
			t.Fatal(err)
		}
		return uc, st, a.ID
	}
	status := func(st *interleaved, id string) domain.ApprovalStatus {
		a, _, _ := st.Get(ctx, id)
		return a.Status
	}

	t.Run("a decision is re-applied after an unrelated write", func(t *testing.T) {
		uc, st, id := setup(t)
		st.once(func() { st.touch(id) })
		if _, err := uc.Decide(ctx, id, true, "alice", ""); err != nil || status(st, id) != domain.ApprovalApproved {
			t.Fatalf("decide = %v, stored %s", err, status(st, id))
		}
	})
	t.Run("the second of two decisions is refused", func(t *testing.T) {
		uc, st, id := setup(t)
		st.once(func() {
			if _, err := uc.Decide(ctx, id, false, "bob", "not this refund"); err != nil {
				t.Errorf("the first decision: %v", err)
			}
		})
		if _, err := uc.Decide(ctx, id, true, "alice", ""); !errors.Is(err, ErrApprovalNotPending) {
			t.Fatalf("the losing decision = %v, want ErrApprovalNotPending", err)
		}
		if got := status(st, id); got != domain.ApprovalDenied {
			t.Fatalf("stored %s, want the first decision (denied)", got)
		}
	})
	t.Run("a use is re-applied after an unrelated write", func(t *testing.T) {
		uc, st, id := setup(t)
		_, _ = uc.Decide(ctx, id, true, "alice", "")
		st.once(func() { st.touch(id) })
		if ok, got, err := uc.Consume(ctx, call); !ok || got != id || err != nil {
			t.Fatalf("consume = %v %q %v, want the approval used", ok, got, err)
		}
	})
	t.Run("the second of two uses is refused", func(t *testing.T) {
		uc, st, id := setup(t)
		_, _ = uc.Decide(ctx, id, true, "alice", "")
		st.once(func() {
			if ok, _, err := uc.Consume(ctx, call); !ok || err != nil {
				t.Errorf("the first use = %v %v", ok, err)
			}
		})
		if ok, _, err := uc.Consume(ctx, call); ok || err != nil {
			t.Fatalf("the losing use = %v %v, want false without an error", ok, err)
		}
	})
	t.Run("retries are bounded and fail closed", func(t *testing.T) {
		uc, st, id := setup(t)
		st.beforeUpdate = func() { st.touch(id) }
		if _, err := uc.Decide(ctx, id, true, "alice", ""); !errors.Is(err, ports.ErrConflict) || st.updates != approvalAttempts {
			t.Fatalf("decide = %v after %d updates, want ErrConflict after %d", err, st.updates, approvalAttempts)
		}
		st.beforeUpdate = nil
		_, _ = uc.Decide(ctx, id, true, "alice", "")
		st.updates, st.beforeUpdate = 0, func() { st.touch(id) }
		if ok, _, err := uc.Consume(ctx, call); ok || !errors.Is(err, ports.ErrConflict) || st.updates != approvalAttempts {
			t.Fatalf("consume = %v %v after %d updates, want refused with ErrConflict after %d", ok, err, st.updates, approvalAttempts)
		}
	})
}

func TestPendingApprovalsAreCappedPerAgent(t *testing.T) {
	ctx := context.Background()
	clock := &fakes.Clock{T: t0}
	uc := &ApproveToolCalls{Store: &fakes.Approvals{}, Clock: clock, IDs: &fakes.IDGen{}, TTL: time.Hour, MaxPending: 2}
	refund := func(agent, order string) domain.ToolCall {
		return domain.ToolCall{Agent: agent, Server: "payments", Tool: "refund", Arguments: map[string]any{"order": order}}
	}
	first, err := uc.Request(ctx, refund("spiffe://a/bot", "o1"), "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := uc.Request(ctx, refund("spiffe://a/bot", "o2"), ""); err != nil {
		t.Fatal(err)
	}
	if _, err := uc.Request(ctx, refund("spiffe://a/bot", "o3"), ""); !errors.Is(err, ErrApprovalLimit) {
		t.Fatalf("a request beyond the cap = %v, want ErrApprovalLimit", err)
	}
	if all, _ := uc.Store.List(ctx, ""); len(all) != 2 {
		t.Fatalf("a refused request was stored: %d approvals", len(all))
	}
	if again, err := uc.Request(ctx, refund("spiffe://a/bot", "o1"), ""); err != nil || again.ID != first.ID {
		t.Fatalf("at the cap an identical call must still find its pending approval: %+v %v", again, err)
	}
	if _, err := uc.Request(ctx, refund("spiffe://a/other", "o3"), ""); err != nil {
		t.Fatalf("the cap is per agent: %v", err)
	}
	if _, err := uc.Decide(ctx, first.ID, false, "alice", "wrong account"); err != nil {
		t.Fatal(err)
	}
	if _, err := uc.Request(ctx, refund("spiffe://a/bot", "o3"), ""); err != nil {
		t.Fatalf("a decided approval must free its place: %v", err)
	}
	clock.T = t0.Add(2 * time.Hour)
	if _, err := uc.Request(ctx, refund("spiffe://a/bot", "o4"), ""); err != nil {
		t.Fatalf("expired approvals must not count: %v", err)
	}
}

// A tool call that cannot get an approval because of the cap says so.
func TestToolCallOverTheApprovalCapSaysWhy(t *testing.T) {
	ctx := context.Background()
	pol := &fakes.Policy{Rules: map[string]func(map[string]any) domain.Decision{RuleToolCall: func(map[string]any) domain.Decision {
		return domain.Decision{Action: domain.ActionRequireApproval, Reasons: []string{"refund needs approval"}}
	}}}
	appr := &ApproveToolCalls{Store: &fakes.Approvals{}, Clock: &fakes.Clock{T: t0}, IDs: &fakes.IDGen{}, MaxPending: 1}
	uc := &DecideToolCall{Policy: pol, Approvals: appr}
	call := func(order string) domain.ToolCall {
		return domain.ToolCall{Agent: "spiffe://a/bot", Tool: "refund", Arguments: map[string]any{"order": order}}
	}
	if v, _ := uc.Decide(ctx, domain.DefaultProfile(), domain.AgentPolicy{}, call("o1")); v.ApprovalID == "" {
		t.Fatalf("the first call must get an approval: %+v", v)
	}
	v, err := uc.Decide(ctx, domain.DefaultProfile(), domain.AgentPolicy{}, call("o2"))
	if err != nil || v.Action != domain.ActionRequireApproval || v.ApprovalID != "" {
		t.Fatalf("over the cap: %v %q %v, want require_approval without an approval", v.Action, v.ApprovalID, err)
	}
	if why := strings.Join(v.Reasons, "; "); !strings.Contains(why, ErrApprovalLimit.Error()) {
		t.Fatalf("reasons %q do not name the cap", why)
	}
}

// failingApprovals cannot be read.
type failingApprovals struct{ fakes.Approvals }

func (*failingApprovals) Get(context.Context, string) (domain.Approval, bool, error) {
	return domain.Approval{}, false, errStoreDown
}

var errStoreDown = errors.New("store is down")

func TestRefusedDecisionsAreTyped(t *testing.T) {
	ctx := context.Background()
	clock := &fakes.Clock{T: t0}
	uc := &ApproveToolCalls{Store: &fakes.Approvals{}, Clock: clock, IDs: &fakes.IDGen{}, TTL: time.Hour}
	request := func(order string) domain.Approval {
		t.Helper()
		a, err := uc.Request(ctx, domain.ToolCall{Agent: "spiffe://a/bot", Tool: "refund", Arguments: map[string]any{"order": order}}, "")
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	stale := request("stale")
	clock.T = t0.Add(2 * time.Hour)
	open, decided := request("open"), request("decided")
	if _, err := uc.Decide(ctx, decided.ID, false, "alice", "wrong order"); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, id, approver string
		want               error
	}{
		{"unknown id", "no-such-id", "alice", ErrApprovalNotFound},
		{"expired", stale.ID, "alice", ErrApprovalExpired},
		{"already decided", decided.ID, "alice", ErrApprovalNotPending},
		{"no approver", open.ID, "", ErrApproverRequired},
		{"the agent itself", open.ID, "spiffe://a/bot", ErrSelfApproval},
	} {
		if _, err := uc.Decidable(ctx, "", tc.id, true, tc.approver, ""); !errors.Is(err, tc.want) {
			t.Errorf("%s: Decidable = %v, want %v", tc.name, err, tc.want)
		}
		if _, err := uc.Decide(ctx, tc.id, true, tc.approver, ""); !errors.Is(err, tc.want) {
			t.Errorf("%s: Decide = %v, want %v", tc.name, err, tc.want)
		}
	}
	if a, err := uc.Decidable(ctx, "", open.ID, true, "alice", ""); err != nil || a.ID != open.ID {
		t.Fatalf("Decidable = %+v %v, want the pending approval", a, err)
	}
	// A denial must say why: refused by Decidable and Decide alike,
	// whatever surface calls them, and nothing is stored.
	for _, reason := range []string{"", "  \t"} {
		if _, err := uc.Decidable(ctx, "", open.ID, false, "alice", reason); !errors.Is(err, ErrReasonRequired) {
			t.Errorf("Decidable(deny, %q) = %v, want ErrReasonRequired", reason, err)
		}
		if _, err := uc.Decide(ctx, open.ID, false, "alice", reason); !errors.Is(err, ErrReasonRequired) {
			t.Errorf("Decide(deny, %q) = %v, want ErrReasonRequired", reason, err)
		}
	}
	if a, _, _ := uc.Store.Get(ctx, open.ID); a.Status != domain.ApprovalPending || a.Approver != "" {
		t.Fatalf("Decidable stored a decision: %+v", a)
	}
	down := &ApproveToolCalls{Store: &failingApprovals{}, Clock: clock, IDs: &fakes.IDGen{}}
	if _, err := down.Decide(ctx, open.ID, true, "alice", ""); !errors.Is(err, errStoreDown) || errors.Is(err, ErrApprovalNotFound) {
		t.Fatalf("a store failure = %v, want the store's error, not a missing approval", err)
	}
}

func TestApprovalsAreLimitedToTheCallersScope(t *testing.T) {
	ctx := context.Background()
	uc := &ApproveToolCalls{Store: &fakes.Approvals{}, Clock: &fakes.Clock{T: t0}, IDs: &fakes.IDGen{}, TTL: time.Hour}
	acme, err := uc.Request(ctx, domain.ToolCall{Agent: "spiffe://acme/bot", Tool: "refund"}, "")
	if err != nil {
		t.Fatal(err)
	}
	other, err := uc.Request(ctx, domain.ToolCall{Agent: "spiffe://other/bot", Tool: "refund"}, "")
	if err != nil {
		t.Fatal(err)
	}
	for scope, want := range map[string][]string{
		"":                  {acme.ID, other.ID},
		"spiffe://acme/*":   {acme.ID},
		"spiffe://other/*":  {other.ID},
		"spiffe://nobody/*": nil,
	} {
		as, err := uc.List(ctx, domain.ApprovalPending, scope)
		var ids []string
		for _, a := range as {
			ids = append(ids, a.ID)
		}
		if err != nil || strings.Join(ids, ",") != strings.Join(want, ",") {
			t.Errorf("List within %q = %v %v, want %v", scope, ids, err, want)
		}
	}
	got, err := uc.DecideWithin(ctx, "spiffe://other/*", acme.ID, true, "carol", "")
	if !errors.Is(err, ErrApprovalNotFound) || got.Agent != "" || got.Arguments != nil {
		t.Fatalf("deciding outside the scope = %+v %v, want ErrApprovalNotFound and no approval", got, err)
	}
	if a, _, _ := uc.Store.Get(ctx, acme.ID); a.Status != domain.ApprovalPending {
		t.Fatalf("a refused decision changed the approval to %s", a.Status)
	}
	if _, err := uc.DecideWithin(ctx, "spiffe://other/*", "no-such-id", true, "carol", ""); !errors.Is(err, ErrApprovalNotFound) {
		t.Fatalf("deciding an unknown id = %v, want ErrApprovalNotFound", err)
	}
	if a, err := uc.DecideWithin(ctx, "spiffe://acme/*", acme.ID, true, "carol", ""); err != nil || a.Status != domain.ApprovalApproved {
		t.Fatalf("deciding inside the scope = %+v %v", a, err)
	}
}

// selectingApprovals filters in the store; a full listing fails the test.
type selectingApprovals struct {
	fakes.Approvals
	t       *testing.T
	queries []domain.ApprovalQuery
}

func (s *selectingApprovals) List(context.Context, domain.ApprovalStatus) ([]domain.Approval, error) {
	s.t.Error("the use case loaded every approval")
	return nil, nil
}

func (s *selectingApprovals) Select(ctx context.Context, q domain.ApprovalQuery) ([]domain.Approval, error) {
	s.queries = append(s.queries, q)
	all, err := s.Approvals.List(ctx, "")
	var out []domain.Approval
	for _, a := range all {
		if q.Matches(a) {
			out = append(out, a)
		}
	}
	return out, err
}

func TestApprovalsAreFilteredByTheStore(t *testing.T) {
	ctx := context.Background()
	clock := &fakes.Clock{T: t0}
	st := &selectingApprovals{t: t}
	uc := &ApproveToolCalls{Store: st, Clock: clock, IDs: &fakes.IDGen{}, TTL: time.Hour}
	call := domain.ToolCall{Agent: "spiffe://a/bot", Server: "payments", Tool: "refund", Arguments: map[string]any{"order": "o1"}}
	stale, err := uc.Request(ctx, call, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(st.queries) != 0 {
		t.Fatalf("Request queried %+v; the store's Create counts the pending approvals (B88)", st.queries)
	}
	clock.T = t0.Add(2 * time.Hour)
	fresh, _ := uc.Request(ctx, call, "")
	for status, want := range map[domain.ApprovalStatus]string{domain.ApprovalPending: fresh.ID, domain.ApprovalExpired: stale.ID} {
		as, err := uc.List(ctx, status, "")
		if err != nil || len(as) != 1 || as[0].ID != want || as[0].Status != status {
			t.Errorf("List(%q) = %+v %v, want %s with that status", status, as, err, want)
		}
		if q := st.queries[len(st.queries)-1]; q.Status != status || !q.Now.Equal(clock.T) {
			t.Errorf("List(%q) selected with %+v, want that status at the clock's time", status, q)
		}
	}
}

// decisionSink keeps published events. Alert rules publish from several
// goroutines, so it locks; tests read events once the work is done.
type decisionSink struct {
	mu     sync.Mutex
	events []domain.DecisionEvent
}

func (s *decisionSink) PublishDecisions(_ context.Context, es ...domain.DecisionEvent) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.events = append(s.events, es...)
	return nil
}

// The tool_call event records the outcome after human approval, not the
// policy's require_approval, and names the approval it used or waits for.
func TestToolCallEventRecordsFinalOutcomeAfterApproval(t *testing.T) {
	ctx := context.Background()
	sink := &decisionSink{}
	log := &DecisionLog{Publisher: sink, Clock: &fakes.Clock{T: t0}, IDs: &fakes.IDGen{}}
	pol := &fakes.Policy{Rules: map[string]func(map[string]any) domain.Decision{RuleToolCall: func(map[string]any) domain.Decision {
		return domain.Decision{Action: domain.ActionRequireApproval, Reasons: []string{"refund needs approval"}, Extra: map[string]any{"control": "approval"}}
	}}}
	appr := &ApproveToolCalls{Store: &fakes.Approvals{}, Clock: &fakes.Clock{T: t0}, IDs: &fakes.IDGen{}, Decisions: log}
	uc := &DecideToolCall{Policy: pol, Decisions: log, Approvals: appr}
	call := domain.ToolCall{Agent: "spiffe://a/bot", Tool: "refund", Arguments: map[string]any{"order": "o1"}}
	last := func(kind domain.DecisionKind) domain.DecisionEvent {
		for i := len(sink.events) - 1; i >= 0; i-- {
			if sink.events[i].Kind == kind {
				return sink.events[i]
			}
		}
		t.Fatalf("no %s event", kind)
		return domain.DecisionEvent{}
	}

	v, _ := uc.Decide(ctx, domain.DefaultProfile(), domain.AgentPolicy{}, call)
	e := last(domain.KindToolCall)
	if v.Action != domain.ActionRequireApproval || v.ApprovalID == "" || e.Action != domain.ActionRequireApproval || e.ApprovalID != v.ApprovalID {
		t.Fatalf("pending: verdict %v %q, event %v %q", v.Action, v.ApprovalID, e.Action, e.ApprovalID)
	}
	if _, err := appr.Decide(ctx, v.ApprovalID, true, "alice", "ok"); err != nil {
		t.Fatal(err)
	}
	w, _ := uc.Decide(ctx, domain.DefaultProfile(), domain.AgentPolicy{}, call)
	e = last(domain.KindToolCall)
	if w.Action != domain.ActionAllow || e.Action != domain.ActionAllow || e.ApprovalID != v.ApprovalID {
		t.Fatalf("approved: verdict %v, event %v %q", w.Action, e.Action, e.ApprovalID)
	}
}

// An approval binds to the session of the call: approving a call in one task
// never covers the same call in another. A call without a session keeps the
// hash it had before sessions were bound, so stored approvals stay valid.
func TestApprovalSessionBinding(t *testing.T) {
	ctx := context.Background()
	sink := &decisionSink{}
	log := &DecisionLog{Publisher: sink, Clock: &fakes.Clock{T: t0}, IDs: &fakes.IDGen{}}
	uc := &ApproveToolCalls{Store: &fakes.Approvals{}, Clock: &fakes.Clock{T: t0}, IDs: &fakes.IDGen{}, TTL: time.Hour, Decisions: log}
	call := func(session string) domain.ToolCall {
		return domain.ToolCall{Agent: "spiffe://a/bot", Server: "bank", Tool: "send_money", Session: session,
			Arguments: map[string]any{"iban": "US133000000121212121212", "amount": 10}}
	}

	legacy := sha256.Sum256([]byte("spiffe://a/bot\x00bank\x00send_money\x00" + `{"amount":10,"iban":"US133000000121212121212"}`))
	if CallHash(call("")) != hex.EncodeToString(legacy[:]) {
		t.Fatal("the hash of a call without a session changed; stored approvals would no longer match")
	}
	if CallHash(call("task-1")) == CallHash(call("task-2")) || CallHash(call("task-1")) == CallHash(call("")) {
		t.Fatal("calls in different sessions must not share a hash")
	}

	a1, err := uc.Request(ctx, call("task-1"), "")
	if err != nil {
		t.Fatal(err)
	}
	a2, err := uc.Request(ctx, call("task-2"), "")
	if err != nil || a2.ID == a1.ID || a1.Session != "task-1" {
		t.Fatalf("each session gets its own approval: %+v %+v %v", a1, a2, err)
	}
	if _, err := uc.Decide(ctx, a1.ID, true, "alice", ""); err != nil {
		t.Fatal(err)
	}
	if ok, _, _ := uc.Consume(ctx, call("task-2")); ok {
		t.Fatal("an approval in task-1 covered the same call in task-2")
	}
	if ok, id, _ := uc.Consume(ctx, call("task-1")); !ok || id != a1.ID {
		t.Fatal("the approved call in its own session must pass")
	}
	for _, e := range sink.events {
		if e.Session != "task-1" && e.ApprovalID == a1.ID {
			t.Fatalf("%s event for a session-bound approval lost the session: %+v", e.Kind, e)
		}
	}
	got, err := uc.Get(ctx, "spiffe://a/*", a2.ID)
	if err != nil || got.Session != "task-2" || got.Status != domain.ApprovalPending {
		t.Fatalf("Get = %+v %v", got, err)
	}
	if _, err := uc.Get(ctx, "spiffe://other/*", a2.ID); !errors.Is(err, ErrApprovalNotFound) {
		t.Fatalf("Get outside the scope = %v, want not found", err)
	}
}

// A denied call stays denied for the approval TTL: retrying it blocks at
// once and requests nothing, so an agent cannot wear the approver down. The
// same call in another session, or after the TTL, is asked again.
func TestDenialStands(t *testing.T) {
	ctx := context.Background()
	clock := &fakes.Clock{T: t0}
	pol := &fakes.Policy{Rules: map[string]func(map[string]any) domain.Decision{RuleToolCall: func(map[string]any) domain.Decision {
		return domain.Decision{Action: domain.ActionRequireApproval, Reasons: []string{"flow: iban came from a tool result"}, Extra: map[string]any{"control": "flow"}}
	}}}
	appr := &ApproveToolCalls{Store: &fakes.Approvals{}, Clock: clock, IDs: &fakes.IDGen{}, TTL: time.Hour}
	uc := &DecideToolCall{Policy: pol, Approvals: appr}
	call := func(session string) domain.ToolCall {
		return domain.ToolCall{Agent: "spiffe://a/bot", Tool: "send_money", Session: session, Arguments: map[string]any{"iban": "US13"}}
	}
	decide := func(session string) domain.Verdict {
		t.Helper()
		v, err := uc.Decide(ctx, domain.DefaultProfile(), domain.AgentPolicy{}, call(session))
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	v := decide("task-1")
	if v.Action != domain.ActionRequireApproval || v.ApprovalID == "" {
		t.Fatalf("first call: %+v", v)
	}
	clock.T = t0.Add(10 * time.Minute)
	if _, err := appr.Decide(ctx, v.ApprovalID, false, "alice", "not this payee"); err != nil {
		t.Fatal(err)
	}
	retry := decide("task-1")
	if retry.Action != domain.ActionBlock || retry.ApprovalID != v.ApprovalID || retry.Control != "flow" ||
		!strings.Contains(strings.Join(retry.Reasons, "; "), "denied by alice") {
		t.Fatalf("a denied call retried must block and name the denial: %+v", retry)
	}
	if pending, _ := appr.List(ctx, domain.ApprovalPending, ""); len(pending) != 0 {
		t.Fatalf("a retry of a denied call requested a new approval: %+v", pending)
	}
	if other := decide("task-2"); other.Action != domain.ActionRequireApproval || other.ApprovalID == v.ApprovalID {
		t.Fatalf("the denial covered another session: %+v", other)
	}
	clock.T = t0.Add(10*time.Minute + time.Hour)
	if later := decide("task-1"); later.Action != domain.ActionRequireApproval || later.ApprovalID == v.ApprovalID {
		t.Fatalf("after the TTL the call is asked again: %+v", later)
	}
}

// unreadableApprovals fails every lookup by hash.
type unreadableApprovals struct{ fakes.Approvals }

func (*unreadableApprovals) FindByHash(context.Context, string) ([]domain.Approval, error) {
	return nil, errStoreDown
}

// A store failure on the tool-call path keeps the call held, names the
// failure in the reasons and is counted.
func TestApprovalStoreErrorsAreNamed(t *testing.T) {
	pol := &fakes.Policy{Rules: map[string]func(map[string]any) domain.Decision{RuleToolCall: func(map[string]any) domain.Decision {
		return domain.Decision{Action: domain.ActionRequireApproval, Reasons: []string{"refund needs approval"}}
	}}}
	var ops []string
	appr := &ApproveToolCalls{Store: &unreadableApprovals{}, Clock: &fakes.Clock{T: t0}, IDs: &fakes.IDGen{},
		OnStoreError: func(op string) { ops = append(ops, op) }}
	uc := &DecideToolCall{Policy: pol, Approvals: appr}
	v, err := uc.Decide(context.Background(), domain.DefaultProfile(), domain.AgentPolicy{},
		domain.ToolCall{Agent: "spiffe://a/bot", Tool: "refund", Session: "s", Arguments: map[string]any{"order": "o1"}})
	if err != nil || v.Action != domain.ActionRequireApproval || v.ApprovalID != "" {
		t.Fatalf("a store failure must keep the call held: %+v %v", v, err)
	}
	if why := strings.Join(v.Reasons, "; "); !strings.Contains(why, "approval store error") || !strings.Contains(why, errStoreDown.Error()) {
		t.Fatalf("reasons %q do not name the store failure", why)
	}
	if strings.Join(ops, ",") != "consume,request" {
		t.Fatalf("store errors counted: %v", ops)
	}
}

// failingDecisions cannot publish.
type failingDecisions struct{}

func (failingDecisions) PublishDecisions(context.Context, ...domain.DecisionEvent) error {
	return errStoreDown
}

// A decision event that cannot be published is counted, not silent; the
// decision itself stands.
func TestDecisionPublishErrorsAreCounted(t *testing.T) {
	var errs []error
	log := &DecisionLog{Publisher: failingDecisions{}, Clock: &fakes.Clock{T: t0}, IDs: &fakes.IDGen{}, OnError: func(err error) { errs = append(errs, err) }}
	log.Record(context.Background(), domain.DecisionEvent{Kind: domain.KindToolCall})
	if len(errs) != 1 || !errors.Is(errs[0], errStoreDown) {
		t.Fatalf("publish errors seen: %v", errs)
	}
}

// TestCallHashUnencodable: arguments encoding/json cannot write (a NaN from
// an in-process caller) never share the hash of empty arguments.
func TestCallHashUnencodable(t *testing.T) {
	empty := CallHash(domain.ToolCall{Agent: "a", Tool: "pay", Arguments: map[string]any{}})
	nan1 := CallHash(domain.ToolCall{Agent: "a", Tool: "pay", Arguments: map[string]any{"amount": math.NaN(), "to": "alice"}})
	nan2 := CallHash(domain.ToolCall{Agent: "a", Tool: "pay", Arguments: map[string]any{"amount": math.NaN(), "to": "eve"}})
	if nan1 == empty || nan2 == empty || nan1 == nan2 {
		t.Fatalf("unencodable arguments collide: empty %s, %s, %s", empty, nan1, nan2)
	}
}

// TestApprovalSweepKeepsDenialsForTheirTTL: finished approvals are pruned
// once Retention has passed, at most one sweep a minute, but never before
// the TTL: a denial pruned early would let a retry of the denied call ask a
// human again instead of being refused (ErrApprovalDenied).
func TestApprovalSweepKeepsDenialsForTheirTTL(t *testing.T) {
	cases := []struct {
		name             string
		retention        time.Duration
		keptAt, prunedAt time.Duration // after the denial
	}{
		{"retention shorter than the TTL", time.Minute, 30 * time.Minute, time.Hour},
		{"default retention", 0, 2 * time.Hour, 24 * time.Hour},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			clock := &fakes.Clock{T: t0}
			st := &fakes.PrunedApprovals{}
			uc := &ApproveToolCalls{Store: st, Clock: clock, IDs: &fakes.IDGen{}, TTL: time.Hour, Retention: tc.retention}
			call := domain.ToolCall{Agent: "spiffe://a/bot", Tool: "send_money", Arguments: map[string]any{"iban": "US13"}}
			a, err := uc.Request(ctx, call, "needs approval")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := uc.Decide(ctx, a.ID, false, "alice", "not this payee"); err != nil {
				t.Fatal(err)
			}
			// Listing sweeps; the denial is still within its TTL or retention.
			clock.T = t0.Add(tc.keptAt)
			if _, err := uc.List(ctx, "", ""); err != nil {
				t.Fatal(err)
			}
			if _, kept, _ := st.Get(ctx, a.ID); !kept {
				t.Fatal("the sweep pruned the denial early")
			}
			if tc.keptAt < time.Hour {
				if _, err := uc.Request(ctx, call, ""); !errors.Is(err, ErrApprovalDenied) {
					t.Fatalf("a retry within the TTL must stay denied: %v", err)
				}
			}
			clock.T = t0.Add(tc.prunedAt)
			if _, err := uc.List(ctx, "", ""); err != nil {
				t.Fatal(err)
			}
			if _, kept, _ := st.Get(ctx, a.ID); kept {
				t.Fatal("the denial outlived its retention")
			}
			// At most one sweep a minute.
			sweeps := st.Sweeps
			clock.T = clock.T.Add(30 * time.Second)
			_, _ = uc.List(ctx, "", "")
			if st.Sweeps != sweeps {
				t.Fatal("swept twice within a minute")
			}
			clock.T = clock.T.Add(30 * time.Second)
			_, _ = uc.List(ctx, "", "")
			if st.Sweeps != sweeps+1 {
				t.Fatal("no sweep a minute later")
			}
		})
	}
}

// An approval that expires without a decision is counted once, by the
// sweep of whichever replica finds it first, and listed as expired; one that
// was approved and not used, or decided, is not counted.
func TestApprovalsThatExpireUndecidedAreCountedOnce(t *testing.T) {
	ctx := context.Background()
	clock := &fakes.Clock{T: t0}
	st := &fakes.PrunedApprovals{}
	var expired atomic.Int32
	ids := &fakes.IDGen{}
	replica := func() *ApproveToolCalls {
		return &ApproveToolCalls{Store: st, Clock: clock, IDs: ids, TTL: time.Hour, OnExpired: func() { expired.Add(1) }}
	}
	a, b := replica(), replica()
	request := func(uc *ApproveToolCalls, order string) domain.Approval {
		t.Helper()
		got, err := uc.Request(ctx, domain.ToolCall{Agent: "spiffe://a/bot", Tool: "refund", Arguments: map[string]any{"order": order}}, "needs approval")
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	waiting, approved, denied := request(a, "o1"), request(a, "o2"), request(b, "o3")
	if _, err := a.Decide(ctx, approved.ID, true, "alice", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Decide(ctx, denied.ID, false, "alice", "no"); err != nil {
		t.Fatal(err)
	}
	if expired.Load() != 0 {
		t.Fatal("counted before anything expired")
	}
	for i := range 3 {
		clock.T = t0.Add(2*time.Hour + time.Duration(i)*time.Minute)
		for _, uc := range []*ApproveToolCalls{a, b} {
			if _, err := uc.List(ctx, "", ""); err != nil {
				t.Fatal(err)
			}
		}
	}
	if n := expired.Load(); n != 1 {
		t.Fatalf("%d approvals counted as expired undecided, want 1 (%s)", n, waiting.ID)
	}
	if got, err := b.Get(ctx, "", waiting.ID); err != nil || got.Status != domain.ApprovalExpired {
		t.Fatalf("the expired approval: %+v %v", got, err)
	}
	if _, err := b.Decide(ctx, waiting.ID, true, "alice", ""); !errors.Is(err, ErrApprovalExpired) {
		t.Fatalf("deciding the counted approval = %v, want ErrApprovalExpired", err)
	}
}

// Of two replicas that list the same expired approval at once, only
// the one whose update is stored counts it.
func TestApprovalExpiryIsCountedByTheUpdateThatWins(t *testing.T) {
	ctx := context.Background()
	clock := &fakes.Clock{T: t0}
	st := &fakes.PrunedApprovals{}
	expired := 0
	replica := func(s ports.ApprovalStore) *ApproveToolCalls {
		return &ApproveToolCalls{Store: s, Clock: clock, IDs: &fakes.IDGen{}, TTL: time.Hour, OnExpired: func() { expired++ }}
	}
	a := replica(st)
	if _, err := a.Request(ctx, domain.ToolCall{Agent: "spiffe://a/bot", Tool: "refund"}, "needs approval"); err != nil {
		t.Fatal(err)
	}
	listed, err := st.List(ctx, "")
	if err != nil || len(listed) != 1 {
		t.Fatalf("listed %+v, %v", listed, err)
	}
	b := replica(staleApprovals{PrunedApprovals: st, listed: listed}) // listed before a's update
	clock.T = t0.Add(2 * time.Hour)
	for _, uc := range []*ApproveToolCalls{a, b} {
		if _, err := uc.List(ctx, "", ""); err != nil {
			t.Fatal(err)
		}
	}
	if st.Sweeps != 3 { // a's request, then a and b
		t.Fatalf("%d sweeps, want one per replica after the expiry", st.Sweeps)
	}
	if expired != 1 {
		t.Fatalf("counted %d times, want once by the update that won", expired)
	}
}

// staleApprovals lists what it was given, as a replica's cache that has not
// seen another's write.
type staleApprovals struct {
	*fakes.PrunedApprovals
	listed []domain.Approval
}

func (s staleApprovals) List(context.Context, domain.ApprovalStatus) ([]domain.Approval, error) {
	return s.listed, nil
}

// Metrics learn of every tool call decided (its session and how flow control
// saw it), of every approval requested (a retry of a pending call asks
// nothing new) and of how long a human took to decide.
func TestApprovalAndFlowOutcomesAreReported(t *testing.T) {
	ctx := context.Background()
	clock := &fakes.Clock{T: t0}
	pol := &fakes.Policy{Rules: map[string]func(map[string]any) domain.Decision{RuleToolCall: func(in map[string]any) domain.Decision {
		if call, _ := in["call"].(map[string]any); call["tool"] == "send_money" {
			return domain.Decision{Action: domain.ActionRequireApproval, Reasons: []string{"flow: iban came from a tool result"},
				Extra: map[string]any{"control": "flow", "flow": map[string]any{"hits": []any{"iban came from a tool result"}}}}
		}
		return domain.Decision{Action: domain.ActionAllow}
	}}}
	var requested int
	type decided struct {
		approved bool
		waited   time.Duration
	}
	var decisions []decided
	appr := &ApproveToolCalls{Store: &fakes.Approvals{}, Clock: clock, IDs: &fakes.IDGen{}, TTL: time.Hour,
		OnRequested: func() { requested++ },
		OnDecided:   func(approved bool, waited time.Duration) { decisions = append(decisions, decided{approved, waited}) }}
	var outcomes []ToolCallOutcome
	uc := &DecideToolCall{Policy: pol, Approvals: appr, OnDecided: func(o ToolCallOutcome) { outcomes = append(outcomes, o) }}
	decide := func(tool, session string) domain.Verdict {
		t.Helper()
		v, err := uc.Decide(ctx, domain.DefaultProfile(), domain.AgentPolicy{FlowMode: domain.FlowStrict},
			domain.ToolCall{Agent: "spiffe://a/bot", Tool: tool, Session: session, Arguments: map[string]any{"iban": "US13"}})
		if err != nil {
			t.Fatal(err)
		}
		return v
	}

	decide("lookup", "task-1")
	held := decide("send_money", "task-1")
	decide("send_money", "task-1") // the same call again: still the one approval
	other := decide("send_money", "task-2")
	want := []ToolCallOutcome{
		{Agent: "spiffe://a/bot", Session: "task-1", FlowMode: domain.FlowStrict},
		{Agent: "spiffe://a/bot", Session: "task-1", FlowMode: domain.FlowStrict, FlowHit: true},
		{Agent: "spiffe://a/bot", Session: "task-1", FlowMode: domain.FlowStrict, FlowHit: true},
		{Agent: "spiffe://a/bot", Session: "task-2", FlowMode: domain.FlowStrict, FlowHit: true},
	}
	if fmt.Sprint(outcomes) != fmt.Sprint(want) {
		t.Fatalf("outcomes = %+v, want %+v", outcomes, want)
	}
	if requested != 2 {
		t.Fatalf("%d approvals requested, want 2 (one per session; a retry asks nothing new)", requested)
	}

	clock.T = t0.Add(90 * time.Second)
	if _, err := appr.Decide(ctx, held.ApprovalID, true, "alice", "ok"); err != nil {
		t.Fatal(err)
	}
	clock.T = t0.Add(10 * time.Minute)
	if _, err := appr.Decide(ctx, other.ApprovalID, false, "alice", "not this payee"); err != nil {
		t.Fatal(err)
	}
	if _, err := appr.Decide(ctx, other.ApprovalID, true, "bob", ""); err == nil {
		t.Fatal("a decided approval was decided again")
	}
	if fmt.Sprint(decisions) != fmt.Sprint([]decided{{true, 90 * time.Second}, {false, 10 * time.Minute}}) {
		t.Fatalf("decisions = %+v, want approved after 90s and denied after 10m, the refused one not counted", decisions)
	}
}

// The name a key holder gives for the person deciding is recorded beside the
// approver: cleaned, on the approval and on the decision event, and it never
// takes part in the checks on the approver.
func TestDecisionOnBehalfOfAPerson(t *testing.T) {
	ctx := context.Background()
	sink := &decisionSink{}
	clock := &fakes.Clock{T: t0}
	uc := &ApproveToolCalls{Store: &fakes.Approvals{}, Clock: clock, IDs: &fakes.IDGen{},
		Decisions: &DecisionLog{Publisher: sink, Clock: clock, IDs: &fakes.IDGen{}}}
	held, err := uc.Request(ctx, domain.ToolCall{Agent: "spiffe://a/bot", Tool: "refund"}, "refunds are held")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := uc.Decide(ctx, held.ID, true, "spiffe://a/bot", "", OnBehalfOf("alice")); !errors.Is(err, ErrSelfApproval) {
		t.Fatalf("a name let the agent approve itself: %v", err)
	}
	a, err := uc.Decide(ctx, held.ID, true, "console", "", OnBehalfOf(" alice\nbob "))
	if err != nil {
		t.Fatal(err)
	}
	if a.Approver != "console" || a.DecidedBy != domain.CapField("alice\nbob") || strings.Contains(a.DecidedBy, "\n") || a.Reason != "" {
		t.Fatalf("approval = %+v", a)
	}
	e := sink.events[len(sink.events)-1]
	if e.Kind != domain.KindApprovalDecided || e.Actor != "console" || e.DecidedBy != a.DecidedBy || len(e.Reasons) != 0 {
		t.Fatalf("event = %+v", e)
	}
}
