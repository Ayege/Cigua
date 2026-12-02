package app

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/thureon/thureon/core/domain"
	"github.com/thureon/thureon/core/ports/fakes"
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
