package app

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
	"github.com/ayege/cigua/core/ports/fakes"
)

// The strings of a structured value that does not pass are recorded once:
// each is inspected on its own without a record, and the verdict says what
// may be forwarded in its place (B118).
func TestInspectPartsRecordsOnce(t *testing.T) {
	const card = "4111 1111 1111 1111"
	withheld := "Blocked by Cigua security policy (CG-PI-001): tool output withheld"
	// The injection detector fires on "BAD" and on "SPLIT" and "ATTACK" in a
	// row; the DLP detector redacts the card number.
	pi := func(_ context.Context, c domain.Content) (ports.DetectResult, error) {
		b := string(c.Body)
		if strings.Contains(b, "BAD") || strings.Contains(b, "SPLIT"+PartSeparator+"ATTACK") {
			return ports.DetectResult{Detections: []domain.Detection{{ID: "CG-PI-001", Score: 0.9}}}, nil
		}
		return ports.DetectResult{}, nil
	}
	dlp := func(_ context.Context, c domain.Content) (ports.DetectResult, error) {
		if i := strings.Index(string(c.Body), card); i >= 0 {
			return ports.DetectResult{Detections: []domain.Detection{{ID: "CG-DLP-001", Score: 0.9, Spans: []domain.Span{{Start: i, End: i + len(card)}}}}}, nil
		}
		return ports.DetectResult{}, nil
	}
	for _, tc := range []struct {
		name     string
		parts    []string
		action   domain.Action
		want     []string // nil: nothing may be forwarded but what passes whole
		findings int
	}{
		{name: "passes", parts: []string{"text", "fine"}, action: domain.ActionAllow},
		{name: "one string blocked", parts: []string{"text", "BAD", "fine"}, action: domain.ActionBlock,
			want: []string{"text", withheld, "fine"}, findings: 1},
		{name: "one string redacted", parts: []string{"text", "card " + card}, action: domain.ActionRedact,
			want: []string{"text", "card [REDACTED]"}, findings: 1},
		{name: "only the whole fails", parts: []string{"SPLIT", "ATTACK"}, action: domain.ActionBlock, findings: 1},
		{name: "what is left still fails", parts: []string{"BAD", "SPLIT", "ATTACK"}, action: domain.ActionBlock, findings: 1},
		{name: "one string", parts: []string{"BAD"}, action: domain.ActionBlock, want: []string{withheld}, findings: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			det := &fakes.Detectors{Refs: []ports.DetectorRef{{Name: "pi"}, {Name: "dlp"}}, Funcs: map[string]fakes.DetectorFunc{"pi": pi, "dlp": dlp}}
			pol := &fakes.Policy{Rules: map[string]func(map[string]any) domain.Decision{RuleRuntimeDecision: runtimePolicy}}
			uc, pub := newInspect(t, det, pol)
			uc.NoNormalize = true
			sink := &decisionSink{}
			uc.Decisions = &DecisionLog{Publisher: sink, Clock: fakes.Clock{T: t0}, IDs: &fakes.IDGen{}}
			c := domain.Content{RequestID: "r1", Direction: domain.DirectionToolResult, Body: []byte(strings.Join(tc.parts, PartSeparator))}
			v, err := uc.InspectParts(context.Background(), domain.DefaultProfile(), c, tc.parts)
			if err != nil {
				t.Fatal(err)
			}
			if v.Action != tc.action || !slices.Equal(v.Parts, tc.want) {
				t.Fatalf("verdict %s with parts %q, want %s with %q", v.Action, v.Parts, tc.action, tc.want)
			}
			if len(sink.events) != 1 || len(pub.Findings) != tc.findings {
				t.Fatalf("recorded %d decisions and %d findings, want 1 and %d", len(sink.events), len(pub.Findings), tc.findings)
			}
		})
	}
}
