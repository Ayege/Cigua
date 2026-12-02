package guard

import (
	"context"
	"fmt"
	"net/http"

	"github.com/thureon/thureon/core/app"
	"github.com/thureon/thureon/core/domain"
)

// MaxParts bounds the parts extracted from one message (SEC-04). Parts past
// the limit are unresolved.
const MaxParts = 32

// extractParts runs the extractor pre-pass (Phase 15.4, ADR-0014): every
// image, audio clip and file found in the message is turned into text once.
// Extracted text becomes ordinary segments (no setter: media is never
// redacted, so a redaction becomes a block). A part that cannot be inspected
// follows the profile's multimodal policy, which always blocks in tool calls
// and tool results (SEC-01).
func (e *Engine) extractParts(ctx context.Context, m Meta, prof domain.Profile, p *parsed, proto domain.Protocol, out *Outcome) {
	if len(p.parts) == 0 {
		return
	}
	parts, over := p.parts, []domain.Part(nil)
	if len(parts) > MaxParts {
		parts, over = parts[:MaxParts], parts[MaxParts:]
	}
	uc := e.Extract
	if uc == nil {
		uc = &app.ExtractParts{}
	}
	exs := uc.Extract(ctx, prof.Multimodal, parts)
	for _, part := range over {
		part.Data = nil
		exs = append(exs, domain.Extraction{Part: part, Unresolved: fmt.Sprintf("more than %d parts in one message", MaxParts)})
	}
	for _, ex := range exs {
		part := ex.Part
		kind := part.Kind
		if kind == "" {
			kind = app.PartKindOf(part.MediaType)
		}
		if ex.Unresolved != "" {
			act := prof.Multimodal.UnresolvedAction(part.Direction)
			reason := fmt.Sprintf("%s part %d (%s) not inspected: %s", kind, part.Index, mediaOr(part.MediaType), ex.Unresolved)
			v := domain.Verdict{RequestID: m.RequestID, Action: act, Profile: prof.Name, Reasons: []string{reason}}
			e.observe(m.Route, proto, part.Direction, v)
			out.Verdicts = append(out.Verdicts, v)
			out.Reasons = append(out.Reasons, reason)
			out.Action = domain.Stricter(out.Action, act)
			continue
		}
		for _, s := range ex.Segments {
			if s.Text == "" {
				continue
			}
			src := string(kind)
			if s.Hidden {
				src += ":hidden"
			}
			p.segments = append(p.segments, segment{dir: part.Direction, role: partRole(part.Role), text: s.Text, source: src})
		}
		if ex.Truncated {
			out.Reasons = append(out.Reasons, fmt.Sprintf("%s part %d: extracted text truncated to the budget", kind, part.Index))
		}
	}
}

// partRole keeps the system role (trusted instructions) and drops the rest.
func partRole(r string) string {
	if r == "system" {
		return r
	}
	return ""
}

func mediaOr(t string) string {
	if t == "" {
		return "unknown type"
	}
	return t
}

func contentFor(m Meta) domain.Content {
	return domain.Content{RequestID: m.RequestID, Direction: domain.DirectionToolCall, Protocol: domain.ProtocolMCP,
		Attributes: map[string]string{"spiffe_id": m.Agent, "route": m.Route, "server": m.Peer}}
}

// provenanceOf labels a segment group by source (ADR-0016): system text is
// trusted; tool results, text extracted from media and messages from other
// agents are untrusted; everything else is user input.
func provenanceOf(d domain.Direction, role, source string, proto domain.Protocol) domain.Provenance {
	switch {
	case role == "system":
		return domain.ProvTrusted
	case d == domain.DirectionToolResult, source != "", proto == domain.ProtocolA2A:
		return domain.ProvUntrusted
	}
	return domain.ProvUser
}

// quarantined returns the refusal for a quarantined identity.
func (e *Engine) quarantined(m Meta, d domain.Direction) (Outcome, bool) {
	q, ok := e.Quarantine.Get(m.Agent)
	if !ok {
		return Outcome{}, false
	}
	return e.refuse(m, FormatText, d, http.StatusForbidden, "agent "+q.Agent+" is quarantined: "+q.Reason), true
}
