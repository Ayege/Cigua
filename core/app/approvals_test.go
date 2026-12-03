package app

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/ayege/cigua/core/domain"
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
		as, err := uc.List(ctx, st)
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

type decisionSink struct{ events []domain.DecisionEvent }

func (s *decisionSink) PublishDecisions(_ context.Context, es ...domain.DecisionEvent) error {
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
