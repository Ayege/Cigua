package opa

import (
	"context"
	"testing"
	"time"

	"github.com/ayege/cigua/catalog"
	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
	"github.com/ayege/cigua/core/ports/fakes"
)

// TestEnsembleThroughInspect runs the real runtime bundle behind
// InspectContent: a 2-of-n rule at a low threshold blocks only when two
// distinct detectors agree, and explains itself when they do not.
func TestEnsembleThroughInspect(t *testing.T) {
	pol, err := New()
	if err != nil {
		t.Fatal(err)
	}
	score := func(v float64) fakes.DetectorFunc {
		return func(context.Context, domain.Content) (ports.DetectResult, error) {
			return ports.DetectResult{Detections: []domain.Detection{{ID: "CG-PI-001", Score: v}}}, nil
		}
	}
	p := domain.DefaultProfile()
	p.Detections["CG-PI-001"] = domain.DetectionRule{Enabled: true, Action: domain.ActionBlock, ActionSet: true, Threshold: 0.3, MinDetectors: 2}
	for _, c := range []struct {
		name   string
		a, b   float64
		want   domain.Action
		reason string
	}{
		{"both agree", 0.35, 0.4, domain.ActionBlock, "CG-PI-001 fired (action block)"},
		{"one high, one low", 0.95, 0.1, domain.ActionAllow, "CG-PI-001 below quorum: 1 of 2 detectors agree"},
	} {
		t.Run(c.name, func(t *testing.T) {
			det := &fakes.Detectors{
				Refs:  []ports.DetectorRef{{Name: "ml"}, {Name: "second"}},
				Funcs: map[string]fakes.DetectorFunc{"ml": score(c.a), "second": score(c.b)},
			}
			uc := &app.InspectContent{Detectors: det, Policy: pol, Catalog: catalog.Default(),
				Clock: fakes.Clock{T: time.Unix(0, 0)}, IDs: &fakes.IDGen{}}
			v, err := uc.Inspect(context.Background(), p, domain.Content{RequestID: "r", Direction: domain.DirectionPrompt, Body: []byte("hello")})
			if err != nil {
				t.Fatal(err)
			}
			found := false
			for _, r := range v.Reasons {
				found = found || r == c.reason
			}
			if v.Action != c.want || !found {
				t.Fatalf("action %v reasons %v", v.Action, v.Reasons)
			}
		})
	}
}
