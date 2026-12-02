// Package guard is the protocol-aware inspection pipeline shared by the Envoy
// ext_proc server, the Scan API and the local guard proxy. It parses LLM and
// agent protocols, inspects each text segment with the right direction, and
// applies the verdict (block, redact, allow) back onto the wire format.
package guard

import (
	"bytes"
	"encoding/json"
	"strings"

	"github.com/thureon/thureon/core/domain"
)

// Format identifies a wire protocol.
type Format string

const (
	FormatChatCompletions Format = "openai.chat"        // POST /v1/chat/completions
	FormatResponses       Format = "openresponses"      // POST /v1/responses (Open Responses, AAIF)
	FormatAnthropic       Format = "anthropic.messages" // POST /v1/messages
	FormatMCP             Format = "mcp"                // JSON-RPC 2.0 Model Context Protocol (AAIF)
	FormatA2A             Format = "a2a"                // JSON-RPC 2.0 Agent2Agent (AAIF)
	FormatText            Format = "text"               // anything else: whole body as text
)

// segment is one inspectable string inside a JSON document.
type segment struct {
	dir  domain.Direction
	role string // "system" for trusted developer instructions, else ""
	text string
	set  func(string) // writes a replacement back into the document
}

// toolCall is a tool invocation found in traffic.
type toolCall struct {
	server, tool string
	args         map[string]any
}

// parsed is a decoded message.
type parsed struct {
	format   Format
	doc      any
	segments []segment
	calls    []toolCall
	model    string
	stream   bool
	rpcID    any // JSON-RPC id for error replies
	usageIn  int
	usageOut int
}

// DetectFormat picks the protocol from the path and body.
func DetectFormat(path string, body []byte) Format {
	p := strings.ToLower(path)
	switch {
	case strings.HasSuffix(p, "/chat/completions"):
		return FormatChatCompletions
	case strings.HasSuffix(p, "/responses"):
		return FormatResponses
	case strings.HasSuffix(p, "/messages") && !strings.Contains(p, "/threads/"):
		return FormatAnthropic
	}
	if bytes.Contains(body, []byte(`"jsonrpc"`)) {
		var probe struct {
			Method string `json:"method"`
		}
		_ = json.Unmarshal(body, &probe)
		if strings.HasPrefix(probe.Method, "message/") || strings.HasPrefix(probe.Method, "tasks/") || strings.Contains(p, "a2a") {
			return FormatA2A
		}
		return FormatMCP
	}
	return FormatText
}

func str(v any) (string, bool) { s, ok := v.(string); return s, ok }

func obj(v any) map[string]any { m, _ := v.(map[string]any); return m }

func arr(v any) []any { a, _ := v.([]any); return a }

// stringField adds a segment for m[key] if it is a string.
func (p *parsed) stringField(m map[string]any, key string, dir domain.Direction) {
	if s, ok := str(m[key]); ok && s != "" {
		p.segments = append(p.segments, segment{dir: dir, text: s, set: func(v string) { m[key] = v }})
	}
}

// systemParts marks the segments it adds as trusted system/developer text.
func (p *parsed) systemParts(m map[string]any, key string) {
	n := len(p.segments)
	p.contentParts(m, key, domain.DirectionPrompt)
	for i := n; i < len(p.segments); i++ {
		p.segments[i].role = "system"
	}
}

// contentParts handles "content": string | [{type: text|input_text|output_text, text}].
func (p *parsed) contentParts(m map[string]any, key string, dir domain.Direction) {
	switch c := m[key].(type) {
	case string:
		p.stringField(m, key, dir)
	case []any:
		for _, part := range c {
			pm := obj(part)
			if pm == nil {
				continue
			}
			switch pm["type"] {
			case "text", "input_text", "output_text", nil:
				p.stringField(pm, "text", dir)
			case "tool_result": // Anthropic tool_result block inside a user message
				p.contentParts(pm, "content", domain.DirectionToolResult)
			}
		}
	}
}

func parseArgs(v any) map[string]any {
	switch a := v.(type) {
	case map[string]any:
		return a
	case string:
		m := map[string]any{}
		if json.Unmarshal([]byte(a), &m) == nil {
			return m
		}
		return map[string]any{"_raw": a}
	}
	return map[string]any{}
}

// parseRequest decodes a request body.
func parseRequest(f Format, body []byte) (*parsed, error) {
	p := &parsed{format: f}
	if f == FormatText {
		p.segments = []segment{{dir: domain.DirectionPrompt, text: string(body)}}
		return p, nil
	}
	if err := json.Unmarshal(body, &p.doc); err != nil {
		return nil, err
	}
	root := obj(p.doc)
	if root == nil {
		return p, nil
	}
	p.model, _ = str(root["model"])
	p.stream, _ = root["stream"].(bool)
	switch f {
	case FormatChatCompletions:
		for _, m := range arr(root["messages"]) {
			mm := obj(m)
			switch mm["role"] {
			case "tool", "function":
				p.contentParts(mm, "content", domain.DirectionToolResult)
			case "system", "developer":
				p.systemParts(mm, "content")
			case "user":
				p.contentParts(mm, "content", domain.DirectionPrompt)
			}
		}
	case FormatResponses:
		if _, ok := str(root["input"]); ok {
			p.stringField(root, "input", domain.DirectionPrompt)
		}
		if _, ok := str(root["instructions"]); ok {
			p.systemParts(root, "instructions")
		}
		for _, it := range arr(root["input"]) {
			im := obj(it)
			switch im["type"] {
			case "function_call_output", "mcp_call_output", "custom_tool_call_output":
				p.stringField(im, "output", domain.DirectionToolResult)
			case "message", nil:
				switch im["role"] {
				case "user":
					p.contentParts(im, "content", domain.DirectionPrompt)
				case "system", "developer":
					p.systemParts(im, "content")
				}
			}
		}
	case FormatAnthropic:
		p.systemParts(root, "system")
		for _, m := range arr(root["messages"]) {
			mm := obj(m)
			if mm["role"] == "user" {
				p.contentParts(mm, "content", domain.DirectionPrompt)
			}
		}
	case FormatMCP:
		p.rpcID = root["id"]
		if root["method"] == "tools/call" {
			params := obj(root["params"])
			name, _ := str(params["name"])
			p.calls = append(p.calls, toolCall{tool: name, args: parseArgs(params["arguments"])})
			if b, err := json.Marshal(params["arguments"]); err == nil {
				p.segments = append(p.segments, segment{dir: domain.DirectionToolCall, text: string(b)})
			}
		}
	case FormatA2A:
		p.rpcID = root["id"]
		params := obj(root["params"])
		if msg := obj(params["message"]); msg != nil {
			for _, part := range arr(msg["parts"]) {
				pm := obj(part)
				if pm["kind"] == "text" || pm["type"] == "text" {
					p.stringField(pm, "text", domain.DirectionPrompt)
				}
			}
			method, _ := str(root["method"])
			p.calls = append(p.calls, toolCall{tool: method, args: map[string]any{}})
		}
	}
	return p, nil
}

// parseResponse decodes a (non-streaming) response body.
func parseResponse(f Format, body []byte) (*parsed, error) {
	p := &parsed{format: f}
	if f == FormatText {
		p.segments = []segment{{dir: domain.DirectionResponse, text: string(body)}}
		return p, nil
	}
	if err := json.Unmarshal(body, &p.doc); err != nil {
		return nil, err
	}
	root := obj(p.doc)
	if root == nil {
		return p, nil
	}
	p.model, _ = str(root["model"])
	usage := obj(root["usage"])
	p.usageIn = intOf(usage["prompt_tokens"]) + intOf(usage["input_tokens"])
	p.usageOut = intOf(usage["completion_tokens"]) + intOf(usage["output_tokens"])
	switch f {
	case FormatChatCompletions:
		for _, c := range arr(root["choices"]) {
			msg := obj(obj(c)["message"])
			p.contentParts(msg, "content", domain.DirectionResponse)
			for _, tc := range arr(msg["tool_calls"]) {
				fn := obj(obj(tc)["function"])
				name, _ := str(fn["name"])
				p.calls = append(p.calls, toolCall{tool: name, args: parseArgs(fn["arguments"])})
				p.stringField(fn, "arguments", domain.DirectionToolCall)
			}
		}
	case FormatResponses:
		for _, it := range arr(root["output"]) {
			im := obj(it)
			switch im["type"] {
			case "message":
				p.contentParts(im, "content", domain.DirectionResponse)
			case "function_call", "mcp_call", "custom_tool_call":
				name, _ := str(im["name"])
				server, _ := str(im["server_label"])
				p.calls = append(p.calls, toolCall{server: server, tool: name, args: parseArgs(im["arguments"])})
				p.stringField(im, "arguments", domain.DirectionToolCall)
			}
		}
	case FormatAnthropic:
		for _, b := range arr(root["content"]) {
			bm := obj(b)
			switch bm["type"] {
			case "text":
				p.stringField(bm, "text", domain.DirectionResponse)
			case "tool_use":
				name, _ := str(bm["name"])
				p.calls = append(p.calls, toolCall{tool: name, args: parseArgs(bm["input"])})
				if b, err := json.Marshal(bm["input"]); err == nil {
					p.segments = append(p.segments, segment{dir: domain.DirectionToolCall, text: string(b)})
				}
			}
		}
	case FormatMCP:
		p.rpcID = root["id"]
		res := obj(root["result"])
		for _, c := range arr(res["content"]) {
			cm := obj(c)
			if cm["type"] == "text" {
				p.stringField(cm, "text", domain.DirectionToolResult)
			}
		}
		// tools/list: tool descriptions are model-visible instructions (tool poisoning).
		for _, t := range arr(res["tools"]) {
			p.stringField(obj(t), "description", domain.DirectionToolResult)
		}
	case FormatA2A:
		p.rpcID = root["id"]
		res := obj(root["result"])
		collect := func(m map[string]any) {
			for _, part := range arr(m["parts"]) {
				pm := obj(part)
				if pm["kind"] == "text" || pm["type"] == "text" {
					p.stringField(pm, "text", domain.DirectionResponse)
				}
			}
		}
		collect(res)
		for _, a := range arr(res["artifacts"]) {
			collect(obj(a))
		}
		if st := obj(res["status"]); st != nil {
			collect(obj(st["message"]))
		}
	}
	return p, nil
}

func intOf(v any) int {
	f, _ := v.(float64)
	return int(f)
}

// sseText reassembles assistant text from a Server-Sent Events stream
// (chat completions deltas, Open Responses output_text deltas, Anthropic
// content_block_delta) and returns it plus the model and usage.
func sseText(body []byte) (text, model string, in, out int) {
	var sb strings.Builder
	for _, line := range bytes.Split(body, []byte("\n")) {
		line = bytes.TrimSpace(line)
		if !bytes.HasPrefix(line, []byte("data:")) {
			continue
		}
		data := bytes.TrimSpace(line[5:])
		if bytes.Equal(data, []byte("[DONE]")) {
			continue
		}
		var ev map[string]any
		if json.Unmarshal(data, &ev) != nil {
			continue
		}
		if m, ok := str(ev["model"]); ok && model == "" {
			model = m
		}
		for _, c := range arr(ev["choices"]) {
			if s, ok := str(obj(obj(c)["delta"])["content"]); ok {
				sb.WriteString(s)
			}
		}
		if ev["type"] == "response.output_text.delta" {
			if s, ok := str(ev["delta"]); ok {
				sb.WriteString(s)
			}
		}
		if ev["type"] == "content_block_delta" {
			if s, ok := str(obj(ev["delta"])["text"]); ok {
				sb.WriteString(s)
			}
		}
		if u := obj(ev["usage"]); u != nil {
			in += intOf(u["prompt_tokens"]) + intOf(u["input_tokens"])
			out += intOf(u["completion_tokens"]) + intOf(u["output_tokens"])
		}
		if r := obj(ev["response"]); r != nil {
			if u := obj(r["usage"]); u != nil {
				in, out = intOf(u["input_tokens"]), intOf(u["output_tokens"])
			}
		}
	}
	return sb.String(), model, in, out
}
