package guard

import (
	"context"
	"fmt"
	"strings"

	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
)

// IDReasoningReplay is the catalog id for an encrypted reasoning item the
// guard did not issue to the request's agent, session and model (B208,
// ADR-0049).
const IDReasoningReplay = "CG-AG-009"

// Encrypted reasoning items, as the providers document them (read
// 2026-12-07):
//   - OpenAI Responses: an output or input item {"type": "reasoning", ...,
//     "encrypted_content": "..."}, returned when store is false or under
//     Zero Data Retention (developers.openai.com/api/docs/guides/reasoning);
//     streamed whole in the events that carry an item or the response.
//   - Anthropic Messages: {"type": "thinking", "thinking", "signature"} and
//     {"type": "redacted_thinking", "data"} content blocks, passed back
//     unmodified; in a stream the signature arrives as a signature_delta
//     just before content_block_stop
//     (platform.claude.com/docs/en/build-with-claude/thinking).
//
// The same block shapes on Bedrock and Vertex are read the same way.

// addReasoning adds the encrypted reasoning items in a decoded document or
// stream event. Only objects count: an item's JSON quoted inside a string is
// text, not an item.
func (p *parsed) addReasoning(v any) {
	switch t := v.(type) {
	case map[string]any:
		ty, _ := t["type"].(string)
		field, kind := "", domain.ReasoningItemKind("")
		switch ty {
		case "reasoning":
			field, kind = "encrypted_content", domain.ReasoningOpenAI
		case "thinking":
			field, kind = "signature", domain.ReasoningThinking
		case "redacted_thinking":
			field, kind = "data", domain.ReasoningRedacted
		}
		if s, ok := t[field].(string); ok && s != "" {
			p.addReasoningItem(domain.ReasoningItem{Kind: kind, Value: s})
		}
		for _, c := range t {
			p.addReasoning(c)
		}
	case []any:
		for _, c := range t {
			p.addReasoning(c)
		}
	}
}

// addReasoningItem adds one item once.
func (p *parsed) addReasoningItem(it domain.ReasoningItem) {
	if p.reasoningSeen == nil {
		p.reasoningSeen = map[domain.ReasoningItem]bool{}
	}
	if !p.reasoningSeen[it] {
		p.reasoningSeen[it] = true
		p.reasoning = append(p.reasoning, it)
	}
}

// signature adds a streamed signature fragment of the content block at idx
// (Anthropic signature_delta); finish joins them.
func (s *stream) signature(idx, frag string) {
	b, ok := s.sigs[idx]
	if !ok {
		b = &strings.Builder{}
		s.sigs[idx] = b
		s.sigOrder = append(s.sigOrder, idx)
	}
	b.WriteString(frag)
}

// finishSignatures adds the streamed thinking signatures as items.
func (s *stream) finishSignatures() {
	for _, idx := range s.sigOrder {
		if v := s.sigs[idx].String(); v != "" {
			s.p.addReasoningItem(domain.ReasoningItem{Kind: domain.ReasoningThinking, Value: v})
		}
	}
}

// reasoningAction is what a request carrying a reasoning item the guard did
// not issue gets: flag, unless the profile lists CG-AG-009 (its action then
// applies; an action stricter than flag blocks). ok is false when the
// profile turns the check off.
func reasoningAction(prof domain.Profile) (domain.Action, bool) {
	r, listed := prof.Detections[IDReasoningReplay]
	switch {
	case !listed:
		return domain.ActionFlag, true
	case !r.Enabled:
		return domain.ActionAllow, false
	case r.Action == domain.ActionAllow || r.Action == domain.ActionFlag:
		return r.Action, true
	}
	return domain.ActionBlock, true
}

// checkReasoning finds the encrypted reasoning items a request carries that
// were not issued to its agent, session and model (B208). It flags them by
// default: a restart or another replica does not know the items this one
// issued (ADR-0040, ADR-0041), and blocking would break live conversations.
// When the check cannot be made, blocking profiles block (fail closed).
func (e *Engine) checkReasoning(ctx context.Context, m Meta, prof domain.Profile, p *parsed, out *Outcome) {
	if e.Reasoning == nil || len(p.reasoning) == 0 {
		return
	}
	action, on := reasoningAction(prof)
	if !on {
		return
	}
	unknown, err := e.Reasoning.Check(ctx, m.Agent, m.Session, p.model, p.reasoning)
	v := domain.Verdict{RequestID: m.RequestID, Action: action}
	var reason string
	switch {
	case err != nil:
		reason = "encrypted reasoning items could not be checked: " + err.Error()
	case len(unknown) > 0:
		// The reason names the kind and count, never the value.
		reason = fmt.Sprintf("%d encrypted reasoning item(s) (%s) were not issued to this agent, session and model", len(unknown), unknown[0].Kind)
	default:
		return
	}
	v.Reasons = []string{reason}
	if err == nil && e.Inspect != nil {
		c := domain.Content{RequestID: m.RequestID, Direction: domain.DirectionPrompt, Protocol: domain.ProtocolLLMChat,
			Attributes: map[string]string{app.AttrAgent: m.Agent, app.AttrSession: m.Session, "route": m.Route, "model": domain.CapField(p.model)}}
		if det, f, ok := e.Inspect.Report(ctx, IDReasoningReplay, reason, c, action); ok {
			v.Detections, v.Findings = append(v.Detections, det), append(v.Findings, f)
		}
	}
	e.observe(m.Route, domain.ProtocolLLMChat, domain.DirectionPrompt, v)
	out.Verdicts = append(out.Verdicts, v)
	out.Reasons = append(out.Reasons, v.Reasons...)
	out.Action = domain.Stricter(out.Action, action)
}

// issueReasoning records the encrypted reasoning items of a reply as issued
// to the request's agent, session and model (m.Model, else the reply's
// model). It runs on every reply the guard read, blocked or not: a windowed
// stream may have reached the client already. A failure is named on the
// reply, which still goes through: the next request that carries the items
// is flagged.
func (e *Engine) issueReasoning(ctx context.Context, m Meta, p *parsed, out *Outcome) {
	if e.Reasoning == nil || len(p.reasoning) == 0 {
		return
	}
	model := m.Model
	if model == "" {
		model = p.model
	}
	if err := e.Reasoning.Issue(ctx, m.Agent, m.Session, model, p.reasoning); err != nil {
		out.Reasons = append(out.Reasons, "encrypted reasoning items could not be recorded ("+err.Error()+"); a request that carries them will get "+IDReasoningReplay)
	}
}
