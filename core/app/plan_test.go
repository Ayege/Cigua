package app

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports/fakes"
)

// The store's own limits are covered by the PlanStore contract
// (adapters/outbound/flowstore/flowstoretest); these tests cover the
// registry's rules and its error mapping.
func TestPlanRegistry(t *testing.T) {
	ctx := context.Background()
	clk := &fakes.Clock{T: t0}
	r := &PlanRegistry{Store: &fakes.Plans{}, Clock: clk, TTL: time.Hour, MaxPlans: 2}
	if _, err := r.Submit(ctx, domain.Plan{Agent: "a"}, ""); err != ErrPlanEmpty {
		t.Fatalf("empty plan: %v", err)
	}
	if p, err := r.Submit(ctx, domain.Plan{Agent: "a", Session: "s", Tools: []string{"x/y"}}, ""); err != nil || !p.ExpiresAt.Equal(t0.Add(time.Hour)) {
		t.Fatalf("submit: %+v %v", p, err)
	}
	if p, err := r.Submit(ctx, domain.Plan{Agent: "a", Session: "s", Tools: []string{"*"}}, ""); err != ErrPlanExists || p.Tools[0] != "x/y" {
		t.Fatalf("second plan must be refused with the live one: %+v %v", p, err)
	}
	if p, err := r.Submit(ctx, domain.Plan{Agent: "a", Session: "s", Tools: []string{"*"}}, "alice"); err != nil || p.ReplacedBy != "alice" {
		t.Fatalf("approver replacement: %+v %v", p, err)
	}
	if _, ok, _ := r.Get(ctx, "a", "other"); ok {
		t.Fatal("plans are per session")
	}
	_, _ = r.Submit(ctx, domain.Plan{Agent: "b", Session: "s", Tools: []string{"x"}}, "")
	if _, err := r.Submit(ctx, domain.Plan{Agent: "c", Session: "s", Tools: []string{"x"}}, ""); err != ErrPlansFull {
		t.Fatalf("a store full of live plans must refuse a new one: %v", err)
	}
	if _, ok, _ := r.Get(ctx, "a", "s"); !ok {
		t.Fatal("a live plan must not be evicted past MaxPlans")
	}
	clk.T = clk.T.Add(2 * time.Hour)
	if _, ok, _ := r.Get(ctx, "b", "s"); ok {
		t.Fatal("plans expire")
	}
	if _, err := r.Submit(ctx, domain.Plan{Agent: "c", Session: "s", Tools: []string{"x"}}, ""); err != nil {
		t.Fatalf("expired plans make room: %v", err)
	}
	var nilReg *PlanRegistry
	if _, ok, err := nilReg.Get(ctx, "a", "s"); ok || err != nil {
		t.Fatal("a nil registry has no plans")
	}
}

func TestOffPlanCallIsReported(t *testing.T) {
	pol := &fakes.Policy{Rules: map[string]func(map[string]any) domain.Decision{RuleRuntimeDecision: runtimePolicy, RuleToolCall: func(in map[string]any) domain.Decision {
		if _, ok := in["plan"]; !ok {
			t.Fatal("the plan must reach the policy")
		}
		return domain.Decision{Action: domain.ActionRequireApproval, Extra: map[string]any{"off_plan": true}}
	}}}
	pub := &fakes.Publisher{}
	uc := &DecideToolCall{Policy: pol, Plans: &PlanRegistry{Store: &fakes.Plans{}, Clock: fakes.Clock{T: t0}},
		Inspect: &InspectContent{Policy: pol, Publisher: pub, Catalog: testCatalog(t), Clock: fakes.Clock{T: t0}, IDs: &fakes.IDGen{}, Detectors: &fakes.Detectors{}}}
	_, _ = uc.Plans.Submit(context.Background(), domain.Plan{Agent: "a", Session: "s", Tools: []string{"crm/lookup"}}, "")
	v, err := uc.Decide(context.Background(), domain.DefaultProfile(), domain.AgentPolicy{}, domain.ToolCall{Agent: "a", Session: "s", Server: "crm", Tool: "export"})
	if err != nil || v.Action != domain.ActionRequireApproval || len(v.Findings) != 1 || v.Findings[0].DetectionID != "CG-AG-001" || v.Findings[0].Score != offPlanScore {
		t.Fatalf("got %+v err %v", v, err)
	}
}

// A plan store that fails refuses submissions with ErrPlanStore, and a call
// whose plan cannot be read is decided against an empty plan: outside it.
func TestPlanStoreFailClosed(t *testing.T) {
	ctx := context.Background()
	var ops []string
	st := &fakes.Plans{Err: errorString("store down")}
	r := &PlanRegistry{Store: st, Clock: fakes.Clock{T: t0}, OnError: func(op string) { ops = append(ops, op) }}
	if _, err := r.Submit(ctx, domain.Plan{Agent: "a", Session: "s", Tools: []string{"x"}}, ""); !errors.Is(err, ErrPlanStore) {
		t.Fatalf("submit: %v", err)
	}
	var plan map[string]any
	pol := &fakes.Policy{Rules: map[string]func(map[string]any) domain.Decision{RuleToolCall: func(in map[string]any) domain.Decision {
		plan, _ = in["plan"].(map[string]any)
		return domain.Decision{Action: domain.ActionAllow}
	}}}
	uc := &DecideToolCall{Policy: pol, Plans: r}
	v, err := uc.Decide(ctx, domain.DefaultProfile(), domain.AgentPolicy{}, domain.ToolCall{Agent: "a", Session: "s", Tool: "x"})
	if err != nil || plan == nil || len(plan["tools"].([]any)) != 0 {
		t.Fatalf("an unreadable plan must reach the policy as an empty plan: %v %v", plan, err)
	}
	if len(v.Reasons) == 0 || v.Unmeasured() == "" {
		t.Fatalf("the verdict must name the plan store error: %+v", v)
	}
	if fmt.Sprint(ops) != "[submit get]" {
		t.Fatalf("errors reported: %v", ops)
	}
}

// An agent that floods the store with throwaway sessions evicts no live
// plan: not another agent's, and not its own to widen it without an approver.
func TestPlanFloodEvictsNoLivePlan(t *testing.T) {
	ctx := context.Background()
	clk := &fakes.Clock{T: t0}
	r := &PlanRegistry{Store: &fakes.Plans{}, Clock: clk, MaxPlansPerAgent: 50}
	agent, other := "spiffe://x/ns/a/sa/bot", "spiffe://x/ns/b/sa/other"
	if _, err := r.Submit(ctx, domain.Plan{Agent: agent, Session: "task-1", Tools: []string{"crm/lookup"}}, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Submit(ctx, domain.Plan{Agent: other, Session: "s", Tools: []string{"fs/read"}}, ""); err != nil {
		t.Fatal(err)
	}
	refused := 0
	for i := range 500 {
		if _, err := r.Submit(ctx, domain.Plan{Agent: agent, Session: fmt.Sprintf("junk-%d", i), Tools: []string{"x/y"}}, ""); err != nil {
			if !errors.Is(err, ErrPlanLimit) {
				t.Fatalf("flood refused with %v", err)
			}
			refused++
		}
	}
	if _, ok, _ := r.Get(ctx, other, "s"); !ok {
		t.Fatal("the flood evicted another agent's live plan")
	}
	if p, ok, _ := r.Get(ctx, agent, "task-1"); !ok || len(p.Tools) != 1 || p.Tools[0] != "crm/lookup" {
		t.Fatalf("the flood evicted the agent's own live plan: %+v %v", p, ok)
	}
	if p, err := r.Submit(ctx, domain.Plan{Agent: agent, Session: "task-1", Tools: []string{"*"}}, ""); !errors.Is(err, ErrPlanExists) {
		t.Fatalf("plan widened to %v without an approver: %v", p.Tools, err)
	}
	if want := 500 - (50 - 1); refused != want {
		t.Fatalf("one agent identity may hold 50 live plans: %d of 500 refused, want %d", refused, want)
	}
	if _, err := r.Submit(ctx, domain.Plan{Agent: other, Session: "s2", Tools: []string{"fs/read"}}, ""); err != nil {
		t.Fatalf("another agent is not affected by the flood: %v", err)
	}
}
