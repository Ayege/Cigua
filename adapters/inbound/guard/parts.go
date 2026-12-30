package guard

import (
	"context"
	"fmt"
	"net/http"

	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
)

// MaxParts bounds the parts extracted from one message (SEC-04). Parts past
// the limit are unresolved.
const MaxParts = 32

// extractParts runs the extractor pre-pass (Phase 15.4, ADR-0014): every
// image, audio clip and file found in the message is turned into text once.
// Extracted text becomes segments of the part's kind (no setter: media is
// never redacted, so a redaction becomes a block), and so does the part's
// own text as written, when its bytes are text too: both are
// inspected together, so what both show is one detection. A
// part that cannot be inspected follows the profile's multimodal policy,
// which always blocks in tool calls and tool results (SEC-01). HTML that no
// extractor serves was still inspected as raw markup, when the guard could
// read all of it: it is reported, not blocked, by default (htmlUnchecked).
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
	kinds := make([]string, len(p.parts)) // by part index, for ofPart
	for _, ex := range exs {
		part := ex.Part
		kind := part.Kind
		if kind == "" {
			kind = app.PartKindOf(part.MediaType)
		}
		kinds[part.Index] = string(kind)
		if ex.Unresolved != "" {
			if ex.HTMLUnchecked() {
				e.htmlUnchecked(ctx, m, prof, proto, ex, string(kind), out)
				continue
			}
			act := prof.Multimodal.UnresolvedAction(part.Direction)
			reason := fmt.Sprintf("%s part %d (%s) not inspected: %s", kind, part.Index, mediaOr(part.MediaType), ex.Unresolved)
			if why := p.unread[part.Index]; why != "" && ex.Unserved {
				reason += "; its markup was not read either: " + why
			}
			v := domain.Verdict{RequestID: m.RequestID, Action: act, Profile: prof.Name, Reasons: []string{reason}, Uninspected: true}
			if ex.Failed {
				v.Fault = "extractor: " + ex.Unresolved
			}
			e.observe(m.Route, proto, part.Direction, v)
			e.record(ctx, m, proto, part.Direction, v)
			out.Verdicts = append(out.Verdicts, v)
			out.Reasons = append(out.Reasons, reason)
			out.Action = domain.Stricter(out.Action, act)
			continue
		}
		for _, s := range ex.Segments {
			if s.Text == "" {
				continue
			}
			p.segments = append(p.segments, segment{dir: part.Direction, role: partRole(part.Role), text: s.Text, source: string(kind), hidden: s.Hidden})
		}
		if ex.Truncated {
			out.Reasons = append(out.Reasons, fmt.Sprintf("%s part %d: extracted text truncated to the budget", kind, part.Index))
		}
	}
	for i := range p.segments {
		if s := &p.segments[i]; s.ofPart > 0 {
			s.source = kinds[s.ofPart-1]
		}
	}
}

// htmlUnchecked reports CG-PI-006 on an HTML part whose raw markup the
// detectors read and which no extractor checked for hidden elements. The
// profile's multimodal.unresolved decides (flag by default; anything
// stricter blocks in a tool call or result). A rule the profile gives the id
// with an action stricter than flag blocks the part in a tool call or result
// alone, where every other unresolved part is refused; in a prompt or a reply
// multimodal.unresolved applies as set. A disabled rule drops the finding:
// the verdict and its reason stay.
func (e *Engine) htmlUnchecked(ctx context.Context, m Meta, prof domain.Profile, proto domain.Protocol, ex domain.Extraction, kind string, out *Outcome) {
	part := ex.Part
	act := prof.Multimodal.HTMLUncheckedAction(part.Direction)
	rule, listed := prof.Detections[app.IDHTMLUnchecked]
	if listed && rule.Enabled && !rule.Action.Passes() {
		// The action every unresolved part gets there: a block in a tool call
		// or result, the profile's own setting elsewhere.
		act = prof.Multimodal.UnresolvedAction(part.Direction)
	}
	c := contentFor(m)
	c.Direction, c.Protocol = part.Direction, proto
	c.Attributes[app.AttrPartKind] = kind
	reason := fmt.Sprintf("%s part %d (%s) not inspected for hidden elements: %s; its text was inspected as raw markup", kind, part.Index, part.MediaType, ex.Unresolved)
	e.guardVerdict(ctx, m, c, app.IDHTMLUnchecked, reason, act, !listed || rule.Enabled, out)
}

// partRole keeps the system role (trusted instructions) and drops the rest.
func partRole(r string) string {
	if r == roleSystem {
		return r
	}
	return ""
}

func mediaOr(t string) string {
	if t == "" {
		return "no declared type"
	}
	return t
}

func contentFor(m Meta) domain.Content {
	attrs := map[string]string{app.AttrAgent: m.Agent, app.AttrSession: m.Session, "route": m.Route, "server": m.Peer}
	if m.SessionSource != "" {
		attrs[app.AttrSessionSource] = string(m.SessionSource)
	}
	return domain.Content{RequestID: m.RequestID, Direction: domain.DirectionToolCall, Protocol: domain.ProtocolMCP,
		Attributes: attrs, UntrustedInputs: m.Untrusted}
}

// promptContent is what a finding the guard reports on an LLM request
// itself is about: reasoning replay (CG-AG-009), provider-held history
// (CG-MT-003).
func promptContent(m Meta, p *parsed) domain.Content {
	attrs := map[string]string{app.AttrAgent: m.Agent, app.AttrSession: m.Session, "route": m.Route, "model": domain.CapField(p.model)}
	if m.SessionSource != "" {
		attrs[app.AttrSessionSource] = string(m.SessionSource)
	}
	return domain.Content{RequestID: m.RequestID, Direction: domain.DirectionPrompt, Protocol: domain.ProtocolLLMChat, Attributes: attrs}
}

// quarantined returns the refusal for a quarantined identity.
func (e *Engine) quarantined(m Meta, d domain.Direction) (Outcome, bool) {
	q, ok := e.Quarantine.Get(m.Agent)
	if !ok {
		return Outcome{}, false
	}
	return e.refuse(m, FormatText, d, http.StatusForbidden, q.BlockReason()), true
}
