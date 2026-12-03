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

func TestPlanRegistry(t *testing.T) {
	clk := &fakes.Clock{T: t0}
	r := &PlanRegistry{Clock: clk, TTL: time.Hour, MaxPlans: 2}
	if _, err := r.Submit(domain.Plan{Agent: "a"}, ""); err != ErrPlanEmpty {
		t.Fatalf("empty plan: %v", err)
	}
	if _, err := r.Submit(domain.Plan{Agent: "a", Session: "s", Tools: []string{"x/y"}}, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Submit(domain.Plan{Agent: "a", Session: "s", Tools: []string{"*"}}, ""); err != ErrPlanExists {
		t.Fatalf("second plan must be refused: %v", err)
	}
	if p, err := r.Submit(domain.Plan{Agent: "a", Session: "s", Tools: []string{"*"}}, "alice"); err != nil || p.ReplacedBy != "alice" {
		t.Fatalf("approver replacement: %+v %v", p, err)
	}
	if _, ok := r.Get("a", "other"); ok {
		t.Fatal("plans are per session")
	}
	_, _ = r.Submit(domain.Plan{Agent: "b", Session: "s", Tools: []string{"x"}}, "")
	if _, err := r.Submit(domain.Plan{Agent: "c", Session: "s", Tools: []string{"x"}}, ""); err != ErrPlansFull {
		t.Fatalf("a registry full of live plans must refuse a new one: %v", err)
	}
	if _, ok := r.Get("a", "s"); !ok {
		t.Fatal("a live plan must not be evicted past MaxPlans")
	}
	clk.T = clk.T.Add(2 * time.Hour)
	if _, ok := r.Get("b", "s"); ok {
		t.Fatal("plans expire")
	}
	if _, err := r.Submit(domain.Plan{Agent: "c", Session: "s", Tools: []string{"x"}}, ""); err != nil {
		t.Fatalf("expired plans make room: %v", err)
	}
	if len(r.plans) != 1 || len(r.order) != 1 || len(r.perAgent) != 1 {
		t.Fatalf("expired plans kept: %d plans, order %v, per agent %v", len(r.plans), r.order, r.perAgent)
	}
	var nilReg *PlanRegistry
	if _, ok := nilReg.Get("a", "s"); ok {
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
	uc := &DecideToolCall{Policy: pol, Plans: &PlanRegistry{Clock: fakes.Clock{T: t0}},
		Inspect: &InspectContent{Policy: pol, Publisher: pub, Catalog: testCatalog(t), Clock: fakes.Clock{T: t0}, IDs: &fakes.IDGen{}, Detectors: &fakes.Detectors{}}}
	_, _ = uc.Plans.Submit(domain.Plan{Agent: "a", Session: "s", Tools: []string{"crm/lookup"}}, "")
	v, err := uc.Decide(context.Background(), domain.DefaultProfile(), domain.AgentPolicy{}, domain.ToolCall{Agent: "a", Session: "s", Server: "crm", Tool: "export"})
	if err != nil || v.Action != domain.ActionRequireApproval || len(v.Findings) != 1 || v.Findings[0].DetectionID != "CG-AG-001" || v.Findings[0].Score != offPlanScore {
		t.Fatalf("got %+v err %v", v, err)
	}
}

func TestPlanResubmissionIsNewestForEviction(t *testing.T) {
	clk := &fakes.Clock{T: t0}
	r := &PlanRegistry{Clock: clk, TTL: time.Hour, MaxPlans: 2}
	submit := func(agent string) {
		t.Helper()
		if _, err := r.Submit(domain.Plan{Agent: agent, Session: "s", Tools: []string{"fs/read"}}, ""); err != nil {
			t.Fatal(err)
		}
	}
	submit("a")
	submit("b")
	clk.T = t0.Add(2 * time.Hour) // both expire
	submit("a")                   // a's new plan is now the newest
	submit("c")                   // full: the oldest (b's expired plan) goes
	if _, ok := r.Get("a", "s"); !ok {
		t.Fatal("a fresh resubmitted plan was evicted as the oldest")
	}
	if _, ok := r.Get("c", "s"); !ok {
		t.Fatal("newest plan missing")
	}
	if _, ok := r.plans[planKey("b", "s")]; ok {
		t.Fatal("the oldest plan should have been evicted")
	}
}

// An agent that floods the registry with throwaway sessions evicts no live
// plan: not another agent's, and not its own to widen it without an approver.
func TestPlanFloodEvictsNoLivePlan(t *testing.T) {
	clk := &fakes.Clock{T: t0}
	r := &PlanRegistry{Clock: clk}
	agent, other := "spiffe://x/ns/a/sa/bot", "spiffe://x/ns/b/sa/other"
	if _, err := r.Submit(domain.Plan{Agent: agent, Session: "task-1", Tools: []string{"crm/lookup"}}, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Submit(domain.Plan{Agent: other, Session: "s", Tools: []string{"fs/read"}}, ""); err != nil {
		t.Fatal(err)
	}
	refused := 0
	for i := range 10000 {
		if _, err := r.Submit(domain.Plan{Agent: agent, Session: fmt.Sprintf("junk-%d", i), Tools: []string{"x/y"}}, ""); err != nil {
			refused++
		}
	}
	if _, ok := r.Get(other, "s"); !ok {
		t.Fatal("the flood evicted another agent's live plan")
	}
	if p, ok := r.Get(agent, "task-1"); !ok || len(p.Tools) != 1 || p.Tools[0] != "crm/lookup" {
		t.Fatalf("the flood evicted the agent's own live plan: %+v %v", p, ok)
	}
	if p, err := r.Submit(domain.Plan{Agent: agent, Session: "task-1", Tools: []string{"*"}}, ""); !errors.Is(err, ErrPlanExists) {
		t.Fatalf("plan widened to %v without an approver: %v", p.Tools, err)
	}
	if want := 10000 - (1000 - 1); refused != want {
		t.Fatalf("one agent identity may hold 1000 live plans: %d of 10000 refused, want %d", refused, want)
	}
	if _, err := r.Submit(domain.Plan{Agent: agent, Session: "task-2", Tools: []string{"x/y"}}, ""); !errors.Is(err, ErrPlanLimit) {
		t.Fatalf("past the limit per agent: %v", err)
	}
	if _, err := r.Submit(domain.Plan{Agent: other, Session: "s2", Tools: []string{"fs/read"}}, ""); err != nil {
		t.Fatalf("another agent is not affected by the flood: %v", err)
	}
}

// The limit per agent counts live plans: expired ones free their place, and
// an approver's replacement takes none.
func TestPlanLimitPerAgentCountsLivePlans(t *testing.T) {
	clk := &fakes.Clock{T: t0}
	r := &PlanRegistry{Clock: clk, TTL: time.Hour, MaxPlansPerAgent: 2}
	submit := func(session, by string) error {
		_, err := r.Submit(domain.Plan{Agent: "a", Session: session, Tools: []string{"fs/read"}}, by)
		return err
	}
	if err := errors.Join(submit("s1", ""), submit("s2", "")); err != nil {
		t.Fatal(err)
	}
	if err := submit("s3", ""); !errors.Is(err, ErrPlanLimit) {
		t.Fatalf("third live plan: %v", err)
	}
	if err := submit("s3", "alice"); !errors.Is(err, ErrPlanLimit) {
		t.Fatalf("an approver's new plan is bounded too: %v", err)
	}
	if err := submit("s1", "alice"); err != nil {
		t.Fatalf("replacing a plan takes no extra place: %v", err)
	}
	clk.T = t0.Add(30 * time.Minute)
	if err := submit("s2", "alice"); err != nil {
		t.Fatal(err)
	}
	clk.T = t0.Add(70 * time.Minute) // s1 (replaced at t0) expired, s2 (replaced later) is live
	if err := submit("s3", ""); err != nil {
		t.Fatalf("an expired plan frees its place: %v", err)
	}
	if _, ok := r.Get("a", "s2"); !ok {
		t.Fatal("a live plan was dropped")
	}
	if err := submit("s4", ""); !errors.Is(err, ErrPlanLimit) {
		t.Fatalf("limit after expiry: %v", err)
	}
}
