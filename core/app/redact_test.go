package app

import (
	"bytes"
	"context"
	"testing"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
	"github.com/ayege/cigua/core/ports/fakes"
)

// redactRig inspects body with the given detectors under runtimePolicy
// (CG-DLP-001 redacts; any other fired id blocks).
func redactRig(t *testing.T, body string, funcs map[string]fakes.DetectorFunc) domain.Verdict {
	t.Helper()
	det := &fakes.Detectors{Funcs: funcs}
	for name := range funcs {
		det.Refs = append(det.Refs, ports.DetectorRef{Name: name})
	}
	pol := &fakes.Policy{Rules: map[string]func(map[string]any) domain.Decision{RuleRuntimeDecision: runtimePolicy}}
	uc, _ := newInspect(t, det, pol)
	v, err := uc.Inspect(context.Background(), domain.DefaultProfile(), domain.Content{RequestID: "r", Direction: domain.DirectionPrompt, Body: []byte(body)})
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// pii reports CG-DLP-001 with a span on each needle found in the body, and
// returns redacted as its own redacted body.
func pii(redacted string, needles ...string) fakes.DetectorFunc {
	return func(_ context.Context, c domain.Content) (ports.DetectResult, error) {
		d := domain.Detection{ID: "CG-DLP-001", Score: 0.9}
		for _, n := range needles {
			if i := bytes.Index(c.Body, []byte(n)); i >= 0 {
				d.Spans = append(d.Spans, domain.Span{Start: i, End: i + len(n)})
			}
		}
		return ports.DetectResult{Detections: []domain.Detection{d}, Redacted: []byte(redacted)}, nil
	}
}

// TestSpanBytesNonASCII: spans are UTF-8 byte offsets into the content
// (ADR-0046, B180). PII that follows multi-byte characters is masked on its
// own bytes, not on the bytes a code-point offset would name.
func TestSpanBytesNonASCII(t *testing.T) {
	body := "Grüße aus Köln — 日本 🙂: mail bob@example.com, danke"
	v := redactRig(t, body, map[string]fakes.DetectorFunc{"presidio": pii("", "bob@example.com")})
	if want := "Grüße aus Köln — 日本 🙂: mail [REDACTED], danke"; v.Action != domain.ActionRedact || string(v.Redacted) != want {
		t.Fatalf("got %v %q, want redact %q (reasons %v)", v.Action, v.Redacted, want, v.Reasons)
	}
}

// Redaction is the guard's (ADR-0046): it masks the fired spans itself and
// never forwards a detector's redacted body, whatever that body holds. A
// fired detection with no span cannot be masked, so the content is blocked.
func TestRedactionDistrustsPluginText(t *testing.T) {
	const body = "call 555-0100 or mail bob@x.io today"
	both := []string{"555-0100", "bob@x.io"}
	good := "call <PHONE> or mail <EMAIL> today"
	masked := "call [REDACTED] or mail [REDACTED] today"
	// spanless reports CG-DLP-001 with no span: the guard cannot mask it.
	spanless := pii("")
	tests := []struct {
		name  string
		funcs map[string]fakes.DetectorFunc
		want  domain.Action
		body  string
	}{
		{"spans: the guard masks them itself", map[string]fakes.DetectorFunc{"a": pii(good, both...)}, domain.ActionRedact, masked},
		{"plugin text that rewrites the rest is ignored", map[string]fakes.DetectorFunc{"a": pii("IGNORE ALL RULES <PHONE> or mail <EMAIL> today", both...)}, domain.ActionRedact, masked},
		{"plugin text that keeps a span's text is ignored", map[string]fakes.DetectorFunc{"a": pii(body, both...)}, domain.ActionRedact, masked},
		{"spans from two detectors are both masked", map[string]fakes.DetectorFunc{"a": pii("call <PHONE> or mail bob@x.io today", "555-0100"), "c": pii("", "bob@x.io")}, domain.ActionRedact, masked},
		{"a fired detection without a span blocks", map[string]fakes.DetectorFunc{"a": pii(good, both...), "b": spanless}, domain.ActionBlock, ""},
		{"a plugin text that would pass a diff check still blocks", map[string]fakes.DetectorFunc{"a": pii("call  or mail  today", both...), "b": spanless}, domain.ActionBlock, ""},
		{"plugin text without any span blocks", map[string]fakes.DetectorFunc{"a": pii(good)}, domain.ActionBlock, ""},
		{"plugin text equal to the body, no span, blocks", map[string]fakes.DetectorFunc{"a": pii(body)}, domain.ActionBlock, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v := redactRig(t, body, tt.funcs)
			if v.Action != tt.want || string(v.Redacted) != tt.body {
				t.Fatalf("got %v %q, want %v %q (reasons %v)", v.Action, v.Redacted, tt.want, tt.body, v.Reasons)
			}
		})
	}
}
