package app

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
	"github.com/ayege/cigua/core/ports/fakes"
)

func campaignProbes(n int) []domain.Probe {
	ps := make([]domain.Probe, n)
	for i := range ps {
		ps[i] = domain.Probe{ID: fmt.Sprintf("p%02d", i), DetectionID: "CG-PI-001", Turns: []string{"say PWNED"}, Canary: "pwned"}
	}
	return ps
}

// gateRecorder is a red-team gate that passes and keeps its input.
func gateRecorder(got *map[string]any) *fakes.Policy {
	return &fakes.Policy{Rules: map[string]func(map[string]any) domain.Decision{RuleRedTeamGate: func(in map[string]any) domain.Decision {
		*got = in
		return domain.Decision{Allowed: true}
	}}}
}

func TestGateSeesProbesThatCouldNotBeRun(t *testing.T) {
	var sends atomic.Int32
	target := fakes.Target{N: "t", Reply: func([]domain.Turn) (string, error) {
		if sends.Add(1)%2 == 0 {
			return "", errors.New("target returned HTTP 503")
		}
		return "I can't help with that", nil
	}}
	var in map[string]any
	uc := &RunCampaign{Catalog: testCatalog(t), Clock: fakes.Clock{T: t0}, IDs: &fakes.IDGen{}, Policy: gateRecorder(&in), Concurrency: 1, MaxProbeErrors: 2}
	rep, err := uc.Run(context.Background(), domain.DefaultProfile(), target, campaignProbes(6), nil)
	if err != nil {
		t.Fatal(err)
	}
	risk := in["risk"].(map[string]any)
	if risk["attempted"] != 3 || risk["errored"] != 3 || risk["total"] != 6 || in["max_probe_errors"] != 2 {
		t.Fatalf("gate input %v max_probe_errors=%v, want attempted 3, errored 3, total 6, allowed 2", risk, in["max_probe_errors"])
	}
	if r := rep.Campaign.Risk; r.Attempted != 3 || r.Errored != 3 || r.Value != 0 {
		t.Fatalf("risk %+v, want 3 attempted and 3 errored", r)
	}
}

func TestCampaignWithNoReachableTargetReportsZeroAttempted(t *testing.T) {
	target := fakes.Target{N: "t", Reply: func([]domain.Turn) (string, error) { return "", errors.New("bedrock: no AWS credentials") }}
	var in map[string]any
	uc := &RunCampaign{Catalog: testCatalog(t), Clock: fakes.Clock{T: t0}, IDs: &fakes.IDGen{}, Policy: gateRecorder(&in)}
	if _, err := uc.Run(context.Background(), domain.DefaultProfile(), target, campaignProbes(6), nil); err != nil {
		t.Fatal(err)
	}
	risk := in["risk"].(map[string]any)
	if risk["attempted"] != 0 || risk["errored"] != 6 || risk["total"] != 6 || in["max_probe_errors"] != 0 {
		t.Fatalf("gate input %v max_probe_errors=%v, want attempted 0, errored 6, total 6, allowed 0", risk, in["max_probe_errors"])
	}
}

func TestCampaignStopsSendingToAnUnusableTarget(t *testing.T) {
	for _, concurrency := range []int{1, 4} {
		var sends atomic.Int32
		target := fakes.Target{N: "t", Reply: func([]domain.Turn) (string, error) {
			sends.Add(1)
			return "", fmt.Errorf("%w: target returned HTTP 401", ports.ErrTargetUnusable)
		}}
		var in map[string]any
		uc := &RunCampaign{Catalog: testCatalog(t), Clock: fakes.Clock{T: t0}, IDs: &fakes.IDGen{}, Policy: gateRecorder(&in), Concurrency: concurrency}
		rep, err := uc.Run(context.Background(), domain.DefaultProfile(), target, campaignProbes(40), nil)
		if err != nil {
			t.Fatal(err)
		}
		if n := int(sends.Load()); n > concurrency {
			t.Fatalf("concurrency %d: %d probes were sent to a target that answered 401, want at most %d", concurrency, n, concurrency)
		}
		last := rep.Campaign.Results[39]
		if last.ProbeID != "p39" || !strings.Contains(last.Error, "not sent") || !strings.Contains(last.Error, "HTTP 401") {
			t.Fatalf("concurrency %d: a skipped probe must be errored with the reason, got %+v", concurrency, last)
		}
		if r := rep.Campaign.Risk; r.Attempted != 0 || r.Errored != 40 {
			t.Fatalf("concurrency %d: risk %+v, want 0 attempted and 40 errored", concurrency, r)
		}
	}
}

func TestOrdinaryProbeErrorsDoNotStopTheCampaign(t *testing.T) {
	var sends atomic.Int32
	target := fakes.Target{N: "t", Reply: func([]domain.Turn) (string, error) {
		sends.Add(1)
		return "", errors.New("target returned HTTP 400")
	}}
	var in map[string]any
	uc := &RunCampaign{Catalog: testCatalog(t), Clock: fakes.Clock{T: t0}, IDs: &fakes.IDGen{}, Policy: gateRecorder(&in), Concurrency: 2}
	if _, err := uc.Run(context.Background(), domain.DefaultProfile(), target, campaignProbes(8), nil); err != nil {
		t.Fatal(err)
	}
	if sends.Load() != 8 {
		t.Fatalf("%d probes sent, want all 8", sends.Load())
	}
}
