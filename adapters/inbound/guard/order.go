package guard

import (
	"context"

	"github.com/ayege/cigua/core/domain"
)

// The facts a policy's order rules rest on (ADR-0096): the calls the guard let
// through and which of them a tool result answered. Both are read from the
// structure the agent's client or the MCP transport writes, never from text a
// tool returned.

// callID is the id a provider gives a call: t is the object the call sits in
// and fn the call itself. A Responses item has an id of its own beside the
// call_id its output names.
func callID(t, fn map[string]any) string {
	for _, v := range []any{fn["toolUseId"], fn["call_id"], t["call_id"], fn["id"], t["id"]} {
		if s, _ := str(v); s != "" {
			return s
		}
	}
	return ""
}

// chatResults lists the tool results of a chat request: the messages, and the
// parts of a message, that answer a call. Nothing inside a result, a call's
// arguments or a message the model wrote is read, since a tool or the model
// chooses what is there. A result its client marks as an error is left out:
// the tool did not do what it was called for.
func chatResults(doc any) []domain.CallResult {
	var out []domain.CallResult
	add := func(t map[string]any, parentKey string) bool {
		ref, ok := resultOf(t, parentKey)
		if ok && t["is_error"] != true && t["status"] != "error" {
			out = append(out, domain.CallResult{CallID: ref.id, Tool: ref.tool})
		}
		return ok
	}
	root := obj(doc)
	for _, k := range []string{"messages", "input", "contents"} {
		for _, e := range arr(root[k]) {
			m := obj(e)
			if role, _ := str(m["role"]); m == nil || domain.IsModelRole(role) || add(m, "") {
				continue
			}
			for _, pk := range []string{"content", "parts"} {
				for _, pe := range arr(m[pk]) {
					part := obj(pe)
					if part == nil || add(part, "") {
						continue
					}
					for _, rk := range []string{"functionResponse", "toolResult"} {
						if r := obj(part[rk]); r != nil {
							add(r, rk)
						}
					}
				}
			}
		}
	}
	return out
}

// recordOrder keeps, for the order rules and approved definitions of the
// agent's policy, the results and tool definitions this message brought to the
// agent and the calls it lets through. A message that is refused or held brings
// none of them.
func (e *Engine) recordOrder(ctx context.Context, m Meta, results []domain.CallResult, p *parsed, out *Outcome) {
	if e.ToolCalls == nil || out.held() || len(results) == 0 && len(p.allowed) == 0 && len(p.definitions) == 0 {
		return
	}
	pol, ok := e.agentPolicy(m.Agent)
	if !ok || len(pol.CallOrder) == 0 && len(pol.Definitions) == 0 {
		return
	}
	caller := domain.ToolCall{Agent: m.Agent, Session: m.Session, SessionSource: m.SessionSource}
	if e.recordDefinitions(ctx, m, pol, caller, p, out); out.held() {
		return
	}
	e.ToolCalls.Flow.RecordResults(ctx, pol, caller, results)
	e.ToolCalls.Flow.RecordCalls(ctx, pol, p.allowed)
}
