package guard

import (
	"bytes"
	"context"
	"log/slog"
	"maps"
	"slices"
	"strings"

	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
)

// The definitions of an agent's tools, as fingerprints a policy can approve
// (ADR-0083).

// inputSchemaKeys name a tool's input schema: MCP, Anthropic, OpenAI and Gemini.
var inputSchemaKeys = []string{"inputSchema", "input_schema", "parameters", "parametersJsonSchema"}

// chatDefinitions lists the tool definitions of a chat request. A tool the
// provider runs, which has no definition the client writes, is not among them.
func chatDefinitions(root map[string]any) []domain.ToolDefinition {
	return slices.Concat(definitionsIn(arr(member(root, "tools"))), definitionsIn(arr(root["functions"])), definitionsIn(arr(obj(root["toolConfig"])["tools"])))
}

// member is the field of m with this name, else the one a client that ignores
// case would take for it. decodeJSON refuses a document that has both.
func member(m map[string]any, name string) any {
	if v, ok := m[name]; ok {
		return v
	}
	for k, v := range m {
		if strings.EqualFold(k, name) {
			return v
		}
	}
	return nil
}

func definitionsIn(tools []any) []domain.ToolDefinition {
	var out []domain.ToolDefinition
	for _, e := range tools {
		t := obj(e)
		for _, k := range []string{"functionDeclarations", "function_declarations"} {
			out = append(out, definitionsIn(arr(t[k]))...)
		}
		name, _ := str(member(t, "name"))
		// Only an entry with no name of its own wraps the definition: beside a
		// name, the wrapper is one more field a client may show.
		for _, k := range []string{"function", "toolSpec"} {
			if in := obj(t[k]); name == "" && in != nil {
				t = in
				name, _ = str(member(t, "name"))
			}
		}
		if name != "" {
			out = append(out, domain.ToolDefinition{ToolRef: domain.ToolRef{Tool: name}, Digest: definitionDigest(t)})
		}
	}
	return out
}

// definitionDigest is over every field of a definition but the ones that say
// nothing to the model or to a person: a field this version does not know
// counts. The schema goes under one name, so a tool has the same digest in an
// MCP server's list and in a request that offers it unchanged.
func definitionDigest(t map[string]any) string {
	d := maps.Clone(t)
	for _, k := range []string{"_meta", "icons", "cache_control", "strict"} {
		delete(d, k)
	}
	if ty, _ := str(d["type"]); ty == "function" || ty == keyCustom {
		delete(d, "type")
	}
	if _, ok := d["description"]; !ok {
		d["description"] = ""
	}
	var schema any = map[string]any{}
	for _, k := range inputSchemaKeys {
		if v, ok := d[k]; ok {
			delete(d, k)
			if v != nil {
				schema = v
			}
			break
		}
	}
	if s := obj(schema); len(s) == 1 && s["json"] != nil { // Bedrock
		schema = s["json"]
	}
	d["inputSchema"] = schema
	return app.ArgsDigest(d)
}

// ToolDefinitions reads the definitions of a tool list as the guard would: the
// JSON-RPC reply to tools/list, also as server-sent events, a chat request, or
// the array of tools alone.
func ToolDefinitions(raw []byte) ([]domain.ToolDefinition, error) {
	raw = bytes.TrimSpace(raw)
	if len(raw) > 0 && raw[0] != '{' && raw[0] != '[' {
		p, err := readResponse("", FormatMCP, "text/event-stream", raw)
		if err != nil {
			return nil, err
		}
		return p.definitions, nil
	}
	doc, err := decodeJSON(raw)
	if err != nil {
		return nil, err
	}
	root := obj(doc)
	if r := obj(member(root, "result")); r != nil {
		root = r
	}
	if root == nil {
		return definitionsIn(arr(doc)), nil
	}
	return chatDefinitions(root), nil
}

// recordDefinitions keeps how the definitions this message gives the session
// compare with the approved ones, and refuses the message when a changed one
// could not be kept: a later call would pass on the earlier record.
func (e *Engine) recordDefinitions(ctx context.Context, m Meta, pol domain.AgentPolicy, caller domain.ToolCall, p *parsed, out *Outcome) {
	if len(p.definitions) == 0 || len(pol.Definitions) == 0 {
		return
	}
	caller.Server = m.Peer
	asked := protocolOf(p.format) == domain.ProtocolLLMChat || m.Listing
	changed, err := e.ToolCalls.Flow.RecordDefinitions(ctx, pol, caller, p.definitions, asked)
	for _, d := range changed {
		slog.Warn("tool definition is not an approved one; its calls wait for a person", "server", domain.CapField(m.Peer), "tool", domain.CapField(d.Tool),
			"digest", d.Digest, "agent", domain.CapField(m.Agent), "request_id", m.RequestID)
	}
	if err != nil {
		v := domain.Verdict{RequestID: m.RequestID, Action: domain.ActionBlock, Fault: "flow state",
			Reasons: []string{"flow state could not record a changed tool definition; blocked (fail closed)"}}
		e.record(ctx, m, protocolOf(p.format), domain.DirectionToolResult, v)
		out.Verdicts, out.Reasons, out.Action = append(out.Verdicts, v), append(out.Reasons, v.Reasons...), domain.ActionBlock
	}
}
