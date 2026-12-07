package app

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
	"github.com/ayege/cigua/core/ports/fakes"
)

type shadowCounts struct {
	mu sync.Mutex
	n  map[string]int
}

func (s *shadowCounts) observe(detector, outcome string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.n[detector+"/"+outcome]++
}

// A shadow detector never changes the live verdict; its would-be decision is
// compared with the live one and only disagreements are recorded.
func TestShadowDetectors(t *testing.T) {
	inj := []domain.DetectionID{"CG-PI-001"}
	tests := []struct {
		name       string
		live       fakes.DetectorFunc
		shadow     fakes.DetectorFunc
		replaces   string
		wantLive   domain.Action
		wantShadow domain.Action
		outcome    string
		events     int
	}{
		{"candidate catches what live misses", detector(nil, 0, ""), detector(inj, 0.9, ""), "pg", domain.ActionAllow, domain.ActionBlock, ShadowDisagree, 1},
		{"candidate clears a live false positive", detector(inj, 0.9, ""), detector(nil, 0, ""), "pg", domain.ActionBlock, domain.ActionAllow, ShadowDisagree, 1},
		{"candidate agrees", detector(inj, 0.9, ""), detector(inj, 0.8, ""), "pg", domain.ActionBlock, 0, ShadowAgree, 0},
		{"additional shadow cannot clear a live detection", detector(inj, 0.9, ""), detector(nil, 0, ""), "", domain.ActionBlock, 0, ShadowAgree, 0},
		{"broken shadow is an error, not a disagreement", detector(nil, 0, ""), func(context.Context, domain.Content) (ports.DetectResult, error) {
			return ports.DetectResult{}, errors.New("boom")
		}, "pg", domain.ActionAllow, 0, ShadowError, 0},
		// A gap in the candidate would apply the failure mode if it were
		// live (ADR-0046): the comparison says so.
		{"candidate with a coverage gap would flag", detector(nil, 0, ""), func(context.Context, domain.Content) (ports.DetectResult, error) {
			return ports.DetectResult{Unchecked: inj}, nil
		}, "pg", domain.ActionAllow, domain.ActionFlag, ShadowDisagree, 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			det := &fakes.Detectors{
				Refs:  []ports.DetectorRef{{Name: "pg"}, {Name: "pg-v2", Shadow: true, Replaces: tt.replaces}},
				Funcs: map[string]fakes.DetectorFunc{"pg": tt.live, "pg-v2": tt.shadow},
			}
			pol := &fakes.Policy{Rules: map[string]func(map[string]any) domain.Decision{RuleRuntimeDecision: runtimePolicy}}
			uc, _ := newInspect(t, det, pol)
			sink := &decisionSink{}
			uc.Decisions = &DecisionLog{Publisher: sink, Clock: fakes.Clock{T: t0}, IDs: &fakes.IDGen{}}
			counts := &shadowCounts{n: map[string]int{}}
			uc.ShadowObserver = counts.observe
			v, err := uc.Inspect(context.Background(), domain.DefaultProfile(),
				domain.Content{RequestID: "r1", Direction: domain.DirectionPrompt, Body: []byte("hello"), Attributes: map[string]string{"route": "chat"}})
			if err != nil {
				t.Fatal(err)
			}
			uc.WaitShadow()
			if v.Action != tt.wantLive {
				t.Fatalf("live action = %v, want %v", v.Action, tt.wantLive)
			}
			for _, d := range v.Detections {
				if d.Detector == "pg-v2" {
					t.Fatal("shadow detections must not reach the live verdict")
				}
			}
			if counts.n["pg-v2/"+tt.outcome] != 1 {
				t.Fatalf("outcomes = %v, want one %s", counts.n, tt.outcome)
			}
			var shadows []domain.DecisionEvent
			for _, e := range sink.events {
				if e.Kind == domain.KindShadowDisagreement {
					shadows = append(shadows, e)
				}
			}
			if len(shadows) != tt.events {
				t.Fatalf("shadow events = %d, want %d", len(shadows), tt.events)
			}
			if tt.events == 1 {
				e := shadows[0]
				if e.Detector != "pg-v2" || e.Action != tt.wantShadow || e.LiveAction != tt.wantLive || e.Route != "chat" || e.RequestID != "r1" {
					t.Fatalf("event = %+v", e)
				}
				if !strings.Contains(e.Reasons[0], "replacing pg") {
					t.Fatalf("reasons = %v", e.Reasons)
				}
			}
		})
	}
}

// Shadow detectors outlive the request: cancelling the request context does
// not cancel the shadow evaluation.
func TestShadowSurvivesRequestCancel(t *testing.T) {
	det := &fakes.Detectors{
		Refs: []ports.DetectorRef{{Name: "pg"}, {Name: "pg-v2", Shadow: true, Replaces: "pg"}},
		Funcs: map[string]fakes.DetectorFunc{"pg": detector(nil, 0, ""), "pg-v2": func(ctx context.Context, _ domain.Content) (ports.DetectResult, error) {
			if ctx.Err() != nil {
				return ports.DetectResult{}, ctx.Err()
			}
			return ports.DetectResult{Detections: []domain.Detection{{ID: "CG-PI-001", Score: 0.9}}}, nil
		}},
	}
	pol := &fakes.Policy{Rules: map[string]func(map[string]any) domain.Decision{RuleRuntimeDecision: runtimePolicy}}
	uc, _ := newInspect(t, det, pol)
	counts := &shadowCounts{n: map[string]int{}}
	uc.ShadowObserver = counts.observe
	ctx, cancel := context.WithCancel(context.Background())
	if _, err := uc.Inspect(ctx, domain.DefaultProfile(), domain.Content{RequestID: "r1", Direction: domain.DirectionPrompt, Body: []byte("x")}); err != nil {
		t.Fatal(err)
	}
	cancel()
	uc.WaitShadow()
	if counts.n["pg-v2/"+ShadowDisagree] != 1 {
		t.Fatalf("outcomes = %v", counts.n)
	}
}

// shadowPercent samples inspections; PartialInspection (window passes) skips them.
func TestShadowSampling(t *testing.T) {
	tests := []struct {
		name    string
		percent int
		rolls   []int
		ctx     func(context.Context) context.Context
		want    int
	}{
		{"unset runs every inspection", 0, nil, nil, 4},
		{"10 percent runs rolls below 10", 10, []int{3, 50, 9, 10}, nil, 2},
		{"100 percent never rolls", 100, nil, nil, 4},
		{"window pass skips shadows", 0, nil, PartialInspection, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			det := &fakes.Detectors{
				Refs:  []ports.DetectorRef{{Name: "pg"}, {Name: "pg-v2", Shadow: true, Replaces: "pg", ShadowPercent: tt.percent}},
				Funcs: map[string]fakes.DetectorFunc{"pg": detector(nil, 0, ""), "pg-v2": detector(nil, 0, "")},
			}
			pol := &fakes.Policy{Rules: map[string]func(map[string]any) domain.Decision{RuleRuntimeDecision: runtimePolicy}}
			uc, _ := newInspect(t, det, pol)
			counts := &shadowCounts{n: map[string]int{}}
			uc.ShadowObserver = counts.observe
			i := 0
			uc.ShadowRoll = func() int {
				if i >= len(tt.rolls) {
					t.Fatal("unexpected roll")
				}
				i++
				return tt.rolls[i-1]
			}
			ctx := context.Background()
			if tt.ctx != nil {
				ctx = tt.ctx(ctx)
			}
			for range 4 {
				if _, err := uc.Inspect(ctx, domain.DefaultProfile(), domain.Content{RequestID: "r", Direction: domain.DirectionPrompt, Body: []byte("x")}); err != nil {
					t.Fatal(err)
				}
				uc.WaitShadow()
			}
			if got := counts.n["pg-v2/"+ShadowAgree]; got != tt.want {
				t.Fatalf("shadow ran %d times, want %d", got, tt.want)
			}
		})
	}
}
