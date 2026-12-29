package guard

import (
	"strings"

	"github.com/ayege/cigua/core/domain"
)

// Which call a tool result answers, as the traffic itself says it, so a held
// call can name the result a value came from (ADR-0016 amendment 13). It is
// for the explanation only: nothing is inspected or decided by it.

// callRef names the call a tool result answers.
type callRef struct{ tool, id string }

// resultType reports the block types that carry a tool's result.
func resultType(ty string) bool {
	return strings.HasSuffix(ty, "_output") || strings.HasSuffix(ty, "_result")
}

// resultOf reads the call t answers from t's own fields; ok is false when t
// is not a tool result.
func resultOf(t map[string]any, parentKey string) (ref callRef, ok bool) {
	ty, _ := str(t["type"])
	role, _ := str(t["role"])
	switch {
	case parentKey == "functionResponse":
		ref.tool, _ = str(t["name"])
		ref.id, _ = str(t["id"])
	case parentKey == "toolResult":
		ref.id, _ = str(t["toolUseId"])
	case role == "tool" || role == roleFunction:
		ref.tool, _ = str(t["name"])
		ref.id, _ = str(t["tool_call_id"])
	case resultType(ty):
		if ref.id, _ = str(t["tool_use_id"]); ref.id == "" {
			ref.id, _ = str(t["call_id"])
		}
	default:
		ref.id, _ = str(t["tool_call_id"])
	}
	return ref, ref != callRef{}
}

// callNames maps the call ids of doc to the tools called. A tool result is
// not read: what it says of calls is its own claim.
func callNames(v any, parentKey string, out map[string]string) {
	switch t := v.(type) {
	case []any:
		for _, c := range t {
			callNames(c, parentKey, out)
		}
	case map[string]any:
		if _, result := resultOf(t, parentKey); result {
			return
		}
		name, _ := str(t["name"])
		var id string
		switch ty, _ := str(t["type"]); {
		case parentKey == keyToolUse:
			id, _ = str(t["toolUseId"])
		case ty == "function_call" || ty == "custom_tool_call":
			id, _ = str(t["call_id"])
		case strings.HasSuffix(ty, "tool_use"):
			id, _ = str(t["id"])
		}
		if fn := obj(t["function"]); fn != nil {
			id, _ = str(t["id"])
			name, _ = str(fn["name"])
		}
		if id != "" && name != "" {
			out[id] = name
		}
		for k, c := range t {
			callNames(c, k, out)
		}
	}
}

// enterResult sets the call the strings under t belong to, when t is a tool
// result and no result encloses it: a result cannot say its text is another
// call's.
func (p *parsed) enterResult(t map[string]any, parentKey string) {
	if p.result != (callRef{}) {
		return
	}
	ref, ok := resultOf(t, parentKey)
	if !ok {
		return
	}
	if ref.tool == "" && ref.id != "" {
		if p.names == nil {
			p.names = map[string]string{}
			callNames(p.doc, "", p.names)
		}
		ref.tool = p.names[ref.id]
	}
	p.result = ref
}

// addSource appends the range [start, end) of the joined text as the call
// ref answers on server, joining it to the range before when that is the
// same call.
func addSource(rs []domain.SourceRange, start, end int, ref callRef, server string) []domain.SourceRange {
	if ref == (callRef{}) && server == "" {
		return rs
	}
	if n := len(rs) - 1; n >= 0 && rs[n].End+len(sep) == start && rs[n].Tool == ref.tool && rs[n].CallID == ref.id && rs[n].Server == server {
		rs[n].End = end
		return rs
	}
	return append(rs, domain.SourceRange{Start: start, End: end, Tool: ref.tool, CallID: ref.id, Server: server})
}
