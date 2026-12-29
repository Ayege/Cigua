package opa_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/ayege/cigua/adapters/outbound/opa"
	"github.com/ayege/cigua/catalog"
	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
	"github.com/ayege/cigua/core/ports/fakes"
)

// discard answers without reading its input: what is left of an inspection
// is mostly the building of the input.
type discard struct{}

func (discard) Decide(context.Context, string, map[string]any) (domain.Decision, error) {
	return domain.Decision{}, nil
}

// BenchmarkInspectDecision measures one inspection of a short prompt under
// a profile of 60 rules, with one detection: "input" with a policy that
// ignores the runtime rule's input, "decision" with the shipped bundle.
func BenchmarkInspectDecision(b *testing.B) {
	bundle, err := opa.New()
	if err != nil {
		b.Fatal(err)
	}
	p := domain.DefaultProfile()
	p.Detections = map[domain.DetectionID]domain.DetectionRule{}
	for i := range 60 {
		p.Detections[domain.DetectionID(fmt.Sprintf("CG-PI-%03d", i))] = domain.DetectionRule{Enabled: true, Action: domain.ActionBlock, Threshold: 0.5}
	}
	det := &fakes.Detectors{Refs: []ports.DetectorRef{{Name: "ml"}}, Funcs: map[string]fakes.DetectorFunc{
		"ml": func(context.Context, domain.Content) (ports.DetectResult, error) {
			return ports.DetectResult{Detections: []domain.Detection{{ID: "CG-PI-001", Score: 0.4}}}, nil
		}}}
	c := domain.Content{RequestID: "r", Direction: domain.DirectionPrompt, Protocol: domain.ProtocolLLMChat, Body: []byte("hello"),
		Attributes: map[string]string{"model": "m", "route": "r"}}
	for name, pol := range map[string]ports.PolicyDecider{"input": discard{}, "decision": bundle} {
		b.Run(name, func(b *testing.B) {
			uc := &app.InspectContent{Detectors: det, Policy: pol, Catalog: catalog.Default(), Clock: fakes.Clock{T: time.Unix(0, 0)}, IDs: &fakes.IDGen{}}
			b.ReportAllocs()
			for b.Loop() {
				if _, err := uc.Inspect(context.Background(), p, c); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
