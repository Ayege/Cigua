package app

import (
	"context"
	"testing"
	"time"

	"github.com/thureon/thureon/core/domain"
	"github.com/thureon/thureon/core/ports/fakes"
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
	_, _ = r.Submit(domain.Plan{Agent: "c", Session: "s", Tools: []string{"x"}}, "")
	if _, ok := r.Get("a", "s"); ok {
		t.Fatal("the oldest plan must be evicted past MaxPlans")
	}
	clk.T = clk.T.Add(2 * time.Hour)
	if _, ok := r.Get("c", "s"); ok {
		t.Fatal("plans expire")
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
	if err != nil || v.Action != domain.ActionRequireApproval || len(v.Findings) != 1 || v.Findings[0].DetectionID != "TH-AG-001" || v.Findings[0].Score != offPlanScore {
		t.Fatalf("got %+v err %v", v, err)
	}
}
