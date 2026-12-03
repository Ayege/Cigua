// Package guard is the protocol-aware inspection pipeline shared by the Envoy
// ext_proc server, the Scan API and the local guard proxy. It parses LLM and
// agent protocols, inspects each text segment with the right direction, and
// applies the verdict (block, redact, allow) back onto the wire format.
//
// Parsing is inspect-by-default (ADR-0015): the known fields of each protocol
// decide the direction and role of a string, and every other string in the
// document is still inspected as untrusted content. A field the guard does
// not know is therefore never a blind spot.
package guard

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/ayege/cigua/core/domain"
)

// Format identifies a wire protocol.
type Format string

const (
	FormatChatCompletions Format = "openai.chat"        // POST /v1/chat/completions
	FormatResponses       Format = "openresponses"      // POST /v1/responses (Open Responses, AAIF)
	FormatAnthropic       Format = "anthropic.messages" // POST /v1/messages
	FormatMCP             Format = "mcp"                // JSON-RPC 2.0 Model Context Protocol (AAIF)
	FormatA2A             Format = "a2a"                // JSON-RPC 2.0 Agent2Agent (AAIF)
	FormatJSON            Format = "json"               // any other JSON API: every string is inspected
	FormatText            Format = "text"               // anything else: whole body as text
)

// Parse errors that always fail closed: the guard and the upstream could read
// such a body differently, so it is never forwarded.
var (
	errDuplicateKey = errors.New("ambiguous JSON: duplicate object key")
	errMalformed    = errors.New("malformed JSON body")
)

// roleSystem marks trusted developer instructions.
const roleSystem = "system"

// segment is one inspectable string inside a JSON document.
type segment struct {
	dir  domain.Direction
	role string // "system" for trusted developer instructions, else ""
	text string
	set  func(string) // writes a replacement back into the document
	// source is set for text extracted from a part: the part kind, with
	// ":hidden" for text that is invisible when rendered.
	source string
}

// toolCall is a tool invocation found in traffic.
type toolCall struct {
	server, tool string
	args         map[string]any
}

// claim identifies one string slot (map key or slice index) in the document.
type claim struct {
	ptr uintptr
	key string
}

// parsed is a decoded message.
type parsed struct {
	format   Format
	doc      any
	segments []segment
	calls    []toolCall
	model    string
	stream   bool
	rpcID    any  // JSON-RPC id for error replies
	batch    bool // JSON-RPC batch: the error reply is an array
	rpcIDs   []any
	usageIn  int
	usageOut int
	// parts are images, audio and files found in the document. They are
	// turned into text by the extractor pre-pass (ADR-0014) and inspected
	// like any other text; remote references are never fetched (SEC-05).
	parts []domain.Part

	claimed map[claim]bool
	skip    map[uintptr]bool // containers already turned into one segment
}

// DetectFormat picks the protocol from the path and body.
func DetectFormat(path string, body []byte) Format {
	p := normPath(path)
	if f, ok := routeFormat(p); ok && (f != FormatJSON || looksJSON(body)) {
		return f // a provider path (catalog/providers.yaml)
	}
	if !looksJSON(body) {
		return FormatText
	}
	// Decode before looking for "jsonrpc": a byte search misses an escaped
	// key ("jsonrpc") that every JSON-RPC server still accepts.
	var doc any
	if json.Unmarshal(body, &doc) != nil {
		return FormatJSON // malformed: parseRequest refuses it
	}
	msgs := rpcMessages(doc)
	if len(msgs) == 0 {
		return FormatJSON
	}
	if strings.Contains(p, "a2a") {
		return FormatA2A
	}
	for _, m := range msgs {
		if method, _ := str(m["method"]); strings.HasPrefix(method, "message/") || strings.HasPrefix(method, "tasks/") {
			return FormatA2A
		}
	}
	return FormatMCP
}

var utf8BOM = []byte{0xEF, 0xBB, 0xBF}

// looksJSON reports whether the body starts like a JSON object or array.
func looksJSON(body []byte) bool {
	b := bytes.TrimLeft(bytes.TrimPrefix(body, utf8BOM), " \t\r\n")
	return len(b) > 0 && (b[0] == '{' || b[0] == '[')
}

// rpcMessages returns the JSON-RPC messages in doc: a single object or a
// batch array (allowed by JSON-RPC 2.0 and by MCP 2025-03-26 servers).
func rpcMessages(doc any) []map[string]any {
	if m := obj(doc); m != nil {
		if _, ok := m["jsonrpc"]; ok {
			return []map[string]any{m}
		}
		return nil
	}
	var out []map[string]any
	for _, e := range arr(doc) {
		if m := obj(e); m != nil {
			if _, ok := m["jsonrpc"]; ok {
				out = append(out, m)
			}
		}
	}
	return out
}

func str(v any) (string, bool) { s, ok := v.(string); return s, ok }

func obj(v any) map[string]any { m, _ := v.(map[string]any); return m }

func arr(v any) []any { a, _ := v.([]any); return a }

func ptrOf(v any) uintptr { return reflect.ValueOf(v).Pointer() }

// hasDuplicateKeys reports whether any object in the JSON document repeats a
// key. Parsers disagree on which value wins, so such a body is refused.
func hasDuplicateKeys(body []byte) bool {
	dec := json.NewDecoder(bytes.NewReader(body))
	type frame struct {
		object  bool
		keys    map[string]bool
		wantKey bool
	}
	var stack []*frame
	for {
		tok, err := dec.Token()
		if err != nil {
			return false // io.EOF, or malformed (reported by Unmarshal)
		}
		top := (*frame)(nil)
		if len(stack) > 0 {
			top = stack[len(stack)-1]
		}
		if d, ok := tok.(json.Delim); ok {
			switch d {
			case '{':
				if top != nil && top.object {
					top.wantKey = true
				}
				stack = append(stack, &frame{object: true, keys: map[string]bool{}, wantKey: true})
			case '[':
				if top != nil && top.object {
					top.wantKey = true
				}
				stack = append(stack, &frame{})
			case '}', ']':
				stack = stack[:len(stack)-1]
			}
			continue
		}
		if top == nil || !top.object {
			continue
		}
		if top.wantKey {
			k, _ := tok.(string)
			if top.keys[k] {
				return true
			}
			top.keys[k] = true
			top.wantKey = false
		} else {
			top.wantKey = true
		}
	}
}

// decodeJSON decodes a JSON body, refusing malformed and ambiguous documents.
func decodeJSON(body []byte) (any, error) {
	var doc any
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, errMalformed
	}
	if hasDuplicateKeys(body) {
		return nil, errDuplicateKey
	}
	return doc, nil
}

// structural keys hold protocol constants, not content. Only a constant
// (isConstant) under one of them is skipped, so the key cannot hide text.
var structuralKeys = map[string]bool{
	"model": true, "role": true, "type": true, "object": true, "jsonrpc": true, "method": true,
	"finish_reason": true, "stop_reason": true, "id": true, "tool_call_id": true, "tool_use_id": true,
	"call_id": true, "item_id": true, "system_fingerprint": true, "status": true, "kind": true,
	"media_type": true, "mime_type": true, "mimeType": true, "service_tier": true, "event": true,
	// Gemini, Bedrock and Cohere constants.
	"finishReason": true, "stopReason": true, "toolUseId": true, "modelVersion": true, "responseId": true,
	"category": true, "probability": true, "anthropic_version": true,
}

const structuralMax = 64

// isConstant reports whether s under key k is a protocol constant: a short
// single token (no spaces) under a structural key. Chat templates of
// self-hosted models render even the role name into the prompt, so anything
// that reads like text is inspected wherever it sits.
func isConstant(k, s string) bool {
	if !structuralKeys[k] || len(s) > structuralMax {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		alnum := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
		if !alnum && strings.IndexByte("_-.:/", c) < 0 {
			return false
		}
	}
	return true
}

// result block types: content a tool returned, wherever it appears.
var resultTypes = map[string]bool{
	"tool_result": true, "function_call_output": true, "mcp_call_output": true, "custom_tool_call_output": true,
	"mcp_tool_result": true, "web_search_tool_result": true, "code_execution_tool_result": true,
	"web_fetch_tool_result": true, "computer_call_output": true, "local_shell_call_output": true,
}

// resultKeys hold what a tool returned, keyed by the field that wraps it:
// Gemini parts {functionResponse: {name, response}}, Bedrock Converse
// content blocks {toolResult: {toolUseId, content}}.
var resultKeys = map[string]bool{"functionResponse": true, "function_response": true, "toolResult": true}

// call block types: {type, name, arguments|input} tool invocations.
var callTypes = map[string]bool{
	"tool_use": true, "server_tool_use": true, "mcp_tool_use": true,
	"function_call": true, "mcp_call": true, "custom_tool_call": true,
}

func (p *parsed) isClaimed(c claim) bool { return p.claimed[c] }

func (p *parsed) claimSlot(c claim) {
	if p.claimed == nil {
		p.claimed = map[claim]bool{}
	}
	p.claimed[c] = true
}

func (p *parsed) skipTree(v any) {
	switch v.(type) {
	case map[string]any, []any:
		if p.skip == nil {
			p.skip = map[uintptr]bool{}
		}
		p.skip[ptrOf(v)] = true
	}
}

// leaf adds one string as a segment. Binary payloads are not text: a base64
// blob or data: URL is inspected as text when it decodes to text, and becomes
// a part for the extractor pre-pass otherwise.
func (p *parsed) leaf(s string, dir domain.Direction, role string, set func(string)) {
	p.leafTyped(s, dir, role, "", set)
}

// leafTyped is leaf for a string whose sibling fields declare a media type
// (MCP {type: image, data, mimeType}, Anthropic source.media_type, Gemini
// inlineData.mimeType): such a string is a payload at any length.
func (p *parsed) leafTyped(s string, dir domain.Direction, role, mediaType string, set func(string)) {
	if strings.TrimSpace(s) == "" {
		return
	}
	if b, mt, isBlob := decodeBlob(s, mediaType != ""); isBlob {
		if mt == "" {
			mt = mediaType
		}
		if isText(b) && !binaryMedia(mt) {
			// Decoded text cannot be written back in place: no setter, so a
			// redaction of it becomes a block.
			p.segments = append(p.segments, segment{dir: dir, role: role, text: string(b)})
			return
		}
		if len(b) == 0 {
			b = nil // nothing to extract: unresolved ("empty part")
		}
		p.addPart(domain.Part{Direction: dir, Role: role, MediaType: mt, Data: b})
		return
	}
	p.segments = append(p.segments, segment{dir: dir, role: role, text: s, set: set})
}

// binaryMedia reports a declared type that is never plain text.
func binaryMedia(mt string) bool {
	return strings.HasPrefix(mt, "image/") || strings.HasPrefix(mt, "audio/") || strings.HasPrefix(mt, "video/") ||
		mt == "application/pdf" || strings.HasPrefix(mt, "application/vnd.")
}

func (p *parsed) addPart(part domain.Part) {
	part.Index = len(p.parts)
	if part.Role == "" {
		part.Role = string(part.Direction)
	}
	p.parts = append(p.parts, part)
}

// decodeBlob recognizes data: URLs and base64 payloads: long ones anywhere,
// any length when typed (a sibling field declares a media type). It returns
// the decoded bytes and the media type of a data: URL.
func decodeBlob(s string, typed bool) (data []byte, mediaType string, isBlob bool) {
	payload := s
	if strings.HasPrefix(s, "data:") {
		head, rest, found := strings.Cut(s, ",")
		if !found || !strings.HasSuffix(strings.ToLower(head), ";base64") {
			return nil, "", false // textual data: URL, inspected as is
		}
		mediaType = strings.ToLower(strings.TrimSuffix(strings.TrimPrefix(head, "data:"), ";base64"))
		mediaType, _, _ = strings.Cut(mediaType, ";")
		payload = rest
	} else if (!typed && len(s) < 512) || len(s) < 8 || strings.ContainsAny(s, " \t") {
		return nil, "", false
	}
	for i := 0; i < len(payload); i++ {
		c := payload[i]
		alnum := c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9'
		if !alnum && strings.IndexByte("+/=-_\r\n", c) < 0 {
			if strings.HasPrefix(s, "data:") {
				return []byte{}, mediaType, true // a payload that does not decode: unresolved
			}
			return nil, "", false
		}
	}
	clean := strings.NewReplacer("\r", "", "\n", "").Replace(payload)
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(clean); err == nil {
			return b, mediaType, true
		}
	}
	if strings.HasPrefix(s, "data:") {
		// A data: URL that does not decode is still a payload: unresolved.
		return []byte{}, mediaType, true
	}
	return nil, "", false
}

// Media parts in wire formats (15.4). mediaTypeKeys name the sibling field
// that declares a payload's type; payloadKeys hold inline payloads; refKeys
// hold remote references, which are never fetched (SEC-05).
var (
	mediaTypeKeys = []string{"mimeType", "mime_type", "media_type", "mediaType", "content_type"}
	payloadKeys   = map[string]bool{"data": true, "blob": true, "bytes": true, "file_data": true, "image_data": true}
	refKeys       = map[string]bool{"url": true, "image_url": true, "file_url": true, "fileUri": true, "file_uri": true, "uri": true, "audio_url": true}
	mediaBlocks   = map[string]bool{"image": true, "image_url": true, "input_image": true, "document": true, "input_file": true,
		"file": true, "input_audio": true, "audio": true, "video": true, "inlineData": true, "fileData": true, "inline_data": true, "file_data": true}
)

// mediaContext reports whether map m describes a media part, and the media
// type it declares.
func mediaContext(m map[string]any, parentKey string) (bool, string) {
	mt := ""
	for _, k := range mediaTypeKeys {
		if v, ok := str(m[k]); ok && v != "" {
			mt = strings.ToLower(v)
			break
		}
	}
	if f, ok := str(m["format"]); ok && mt == "" && (parentKey == "input_audio" || m["type"] == "input_audio") {
		mt = "audio/" + strings.ToLower(f) // OpenAI input_audio {data, format: wav|mp3}
	}
	ty, _ := str(m["type"])
	kind, _ := str(m["kind"])
	return mediaBlocks[ty] || mediaBlocks[kind] || mediaBlocks[parentKey] || mt != "", mt
}

// isRef reports a remote reference value.
func isRef(s string) bool {
	i := strings.Index(s, "://")
	return i > 0 && i < 12 && !strings.ContainsAny(s, " \n")
}

// isText reports whether b is valid UTF-8 made almost entirely of printable
// characters (so images, audio and archives are not passed to text detectors).
func isText(b []byte) bool {
	if len(b) == 0 || !utf8.Valid(b) {
		return false
	}
	n, good := 0, 0
	for _, r := range string(b) {
		n++
		if unicode.IsPrint(r) || unicode.IsSpace(r) {
			good++
		}
	}
	return good*10 >= n*9
}

// walkOpts configures a document walk.
type walkOpts struct {
	// request applies role and result-block rules (who wrote the text).
	request bool
	// strict inspects every string, including short structural ones
	// (unknown JSON APIs, where no key has a known meaning).
	strict bool
}

// walk adds a segment for every unclaimed string under v.
func (p *parsed) walk(v any, dir domain.Direction, role string, o walkOpts) {
	p.walkIn(v, dir, role, o, "")
}

// walkIn is walk with the key under which v sits (media part detection).
func (p *parsed) walkIn(v any, dir domain.Direction, role string, o walkOpts, parentKey string) {
	switch t := v.(type) {
	case map[string]any:
		ptr := ptrOf(t)
		if p.skip[ptr] {
			return
		}
		media, mediaType := mediaContext(t, parentKey)
		for _, k := range []string{"inputSchema", "input_schema", "parameters"} {
			if _, def := t[k]; def {
				p.claimToolName(t) // a tool definition: its name is an identifier
				break
			}
		}
		if o.request {
			if ty, _ := str(t["type"]); resultTypes[ty] {
				dir, role = domain.DirectionToolResult, ""
			} else if resultKeys[parentKey] {
				dir, role = domain.DirectionToolResult, ""
			} else if r, ok := str(t["role"]); ok {
				switch r {
				case "tool", "function":
					dir, role = domain.DirectionToolResult, ""
				case "system", "developer":
					dir, role = domain.DirectionPrompt, roleSystem
				default:
					// user, assistant history and any role the guard does
					// not know: untrusted prompt content.
					dir, role = domain.DirectionPrompt, ""
				}
			}
		}
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			s, ok := t[k].(string)
			if !ok {
				p.walkIn(t[k], dir, role, o, k)
				continue
			}
			c := claim{ptr, k}
			if p.isClaimed(c) || (!o.strict && isConstant(k, s)) {
				continue
			}
			p.claimSlot(c)
			if media && refKeys[k] && isRef(s) {
				// A remote image or file: never fetched, so unresolved. The
				// URL itself is still inspected as text.
				p.addPart(domain.Part{Direction: dir, Role: role, MediaType: mediaType, Ref: s})
			}
			if media && (payloadKeys[k] || refKeys[k]) {
				p.leafTyped(s, dir, role, mediaType, func(v string) { t[k] = v })
				continue
			}
			p.leaf(s, dir, role, func(v string) { t[k] = v })
		}
	case []any:
		if len(t) == 0 {
			return
		}
		ptr := ptrOf(t)
		if p.skip[ptr] {
			return
		}
		for i := range t {
			s, ok := t[i].(string)
			if !ok {
				p.walk(t[i], dir, role, o)
				continue
			}
			c := claim{ptr, strconv.Itoa(i)}
			if p.isClaimed(c) {
				continue
			}
			p.claimSlot(c)
			p.leaf(s, dir, role, func(v string) { t[i] = v })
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

// addCall records a tool call and its arguments as one TOOL_CALL segment.
// holder[key] is the arguments value (a JSON string or an object).
func (p *parsed) addCall(server, name string, holder map[string]any, key string) {
	p.calls = append(p.calls, toolCall{server: server, tool: name, args: parseArgs(holder[key])})
	p.claimToolName(holder)
	switch a := holder[key].(type) {
	case string:
		c := claim{ptrOf(holder), key}
		if !p.isClaimed(c) && a != "" {
			p.claimSlot(c)
			p.segments = append(p.segments, segment{dir: domain.DirectionToolCall, text: a, set: func(v string) { holder[key] = v }})
		}
	case map[string]any, []any:
		if b, err := json.Marshal(a); err == nil {
			p.skipTree(a)
			p.segments = append(p.segments, segment{dir: domain.DirectionToolCall, text: string(b)})
		}
	}
}

// claimToolName keeps a tool name that is a single identifier out of the
// inspected text: it is the call's identity, which AgentPolicy decides, and
// joined to the arguments it makes command-injection rules misfire. A name
// that reads like text (spaces, punctuation) is still inspected.
func (p *parsed) claimToolName(holder map[string]any) {
	if n, ok := str(holder["name"]); ok && isIdentifier(n) {
		p.claimSlot(claim{ptrOf(holder), "name"})
	}
}

// isIdentifier reports a short token of letters, digits and _ - . / :
func isIdentifier(s string) bool {
	if s == "" || len(s) > 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		alnum := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
		if !alnum && strings.IndexByte("_-./:", c) < 0 {
			return false
		}
	}
	return true
}

// findCalls records every tool invocation in a model response, whatever the
// provider's shape: OpenAI tool_calls and legacy function_call, Anthropic and
// Bedrock tool use, Open Responses call items, Gemini functionCall, Ollama.
func (p *parsed) findCalls(v any) {
	switch t := v.(type) {
	case []any:
		if len(t) == 0 || p.skip[ptrOf(t)] {
			return
		}
		for _, e := range t {
			p.findCalls(e)
		}
	case map[string]any:
		if p.skip[ptrOf(t)] {
			return
		}
		handled := map[string]bool{}
		for _, k := range []string{"function", "function_call", "functionCall", "toolUse"} {
			fn := obj(t[k])
			name, ok := str(fn["name"])
			if !ok || name == "" {
				continue
			}
			if _, def := fn["parameters"]; def {
				continue // a tool definition echoed back, not a call
			}
			for _, ak := range []string{"arguments", "args", "input"} {
				if _, has := fn[ak]; has {
					p.addCall("", name, fn, ak)
					handled[k] = true
					break
				}
			}
			if !handled[k] {
				p.calls = append(p.calls, toolCall{tool: name, args: map[string]any{}})
				handled[k] = true
			}
		}
		if ty, _ := str(t["type"]); callTypes[ty] {
			if name, ok := str(t["name"]); ok && name != "" {
				server, _ := str(t["server_label"])
				if server == "" {
					server, _ = str(t["server_name"])
				}
				done := false
				for _, ak := range []string{"arguments", "input"} {
					if _, has := t[ak]; has {
						p.addCall(server, name, t, ak)
						done = true
						break
					}
				}
				if !done {
					p.calls = append(p.calls, toolCall{server: server, tool: name, args: map[string]any{}})
				}
			}
		}
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if !handled[k] {
				p.findCalls(t[k])
			}
		}
	}
}

// parseRequest decodes a request body.
func parseRequest(f Format, body []byte) (*parsed, error) {
	p := &parsed{format: f}
	if f == FormatText {
		p.segments = []segment{{dir: domain.DirectionPrompt, text: string(body)}}
		return p, nil
	}
	doc, err := decodeJSON(body)
	if err != nil {
		return nil, err
	}
	p.doc = doc
	root := obj(doc)
	if root != nil {
		p.model, _ = str(root["model"])
		p.stream, _ = root["stream"].(bool)
	}
	req := walkOpts{request: true, strict: f == FormatJSON}
	switch f {
	case FormatMCP:
		p.rpcRequest(rpcMessages(doc), domain.DirectionToolCall, func(m map[string]any) {
			if m["method"] != "tools/call" {
				return
			}
			params := obj(m["params"])
			name, _ := str(params["name"])
			if _, ok := params["arguments"]; ok {
				p.addCall("", name, params, "arguments")
			} else {
				p.calls = append(p.calls, toolCall{tool: name, args: map[string]any{}})
				p.claimToolName(params)
			}
		})
	case FormatA2A:
		p.rpcRequest(rpcMessages(doc), domain.DirectionPrompt, func(m map[string]any) {
			if obj(obj(m["params"])["message"]) != nil {
				method, _ := str(m["method"])
				p.calls = append(p.calls, toolCall{tool: method, args: map[string]any{}})
			}
		})
	default:
		if root != nil {
			// Trusted developer instructions at the top level.
			for _, k := range []string{"system", "instructions", "systemInstruction", "system_instruction"} {
				if _, ok := root[k]; ok {
					p.walkKey(root, k, domain.DirectionPrompt, roleSystem, walkOpts{strict: req.strict})
				}
			}
			// Tool definitions are model-visible instructions that often come
			// from third-party MCP servers (tool poisoning).
			// Bedrock puts them under toolConfig; Cohere's documents are
			// retrieved content (RAG), untrusted like a tool result.
			for _, k := range []string{"tools", "functions", "toolConfig", "documents"} {
				if _, ok := root[k]; ok {
					p.walkKey(root, k, domain.DirectionToolResult, "", walkOpts{strict: req.strict})
				}
			}
		}
		p.walk(doc, domain.DirectionPrompt, "", req)
	}
	return p, nil
}

// walkKey walks m[key], including when the value itself is a string.
func (p *parsed) walkKey(m map[string]any, key string, dir domain.Direction, role string, o walkOpts) {
	if s, ok := m[key].(string); ok {
		c := claim{ptrOf(m), key}
		if !p.isClaimed(c) {
			p.claimSlot(c)
			p.leaf(s, dir, role, func(v string) { m[key] = v })
		}
		return
	}
	p.walk(m[key], dir, role, o)
}

// rpcRequest handles JSON-RPC requests (single or batch): each(m) records
// protocol-specific calls, then every remaining string is inspected.
func (p *parsed) rpcRequest(msgs []map[string]any, dir domain.Direction, each func(map[string]any)) {
	_, isBatch := p.doc.([]any)
	p.batch = isBatch
	for i, m := range msgs {
		if i == 0 {
			p.rpcID = m["id"]
		}
		p.rpcIDs = append(p.rpcIDs, m["id"])
		each(m)
	}
	p.walk(p.doc, dir, "", walkOpts{})
}

// parseResponse decodes a (non-streaming) response body.
func parseResponse(f Format, body []byte) (*parsed, error) {
	p := &parsed{format: f}
	if f == FormatText {
		p.segments = []segment{{dir: domain.DirectionResponse, text: string(body)}}
		return p, nil
	}
	doc, err := decodeJSON(body)
	if err != nil {
		return nil, err
	}
	p.doc = doc
	p.responseDoc(doc)
	return p, nil
}

// responseDoc inspects one decoded response document (also one stream event).
func (p *parsed) responseDoc(doc any) {
	root := obj(doc)
	if root != nil {
		if m, ok := str(root["model"]); ok && p.model == "" {
			p.model = m
		}
		p.addUsage(obj(root["usage"]))
		p.addUsage(obj(root["usageMetadata"]))
	}
	if msgs := rpcMessages(doc); len(msgs) > 0 && (p.format == FormatMCP || p.format == FormatA2A || p.format == FormatJSON || p.format == FormatText) {
		dir := domain.DirectionToolResult
		if p.format == FormatA2A {
			dir = domain.DirectionResponse
		}
		_, isBatch := doc.([]any)
		p.batch = p.batch || isBatch
		for _, m := range msgs {
			if p.rpcID == nil {
				p.rpcID = m["id"]
			}
			p.rpcIDs = append(p.rpcIDs, m["id"])
		}
		// Results, errors and server-to-client requests (sampling,
		// elicitation) are all content the agent will read.
		p.walk(doc, dir, "", walkOpts{})
		return
	}
	p.findCalls(doc)
	if p.format == FormatResponses && root != nil {
		// The Responses API echoes the request's own instructions and tool
		// definitions; they were inspected on the way in.
		for _, k := range []string{"instructions", "tools"} {
			p.skipTree(root[k])
			if _, ok := root[k].(string); ok {
				p.claimSlot(claim{ptrOf(root), k})
			}
		}
	}
	p.walk(doc, domain.DirectionResponse, "", walkOpts{strict: p.format == FormatJSON})
}

func (p *parsed) addUsage(u map[string]any) {
	if u == nil {
		return
	}
	in := intOf(u["prompt_tokens"]) + intOf(u["input_tokens"]) + intOf(u["promptTokenCount"]) + intOf(u["inputTokens"])
	out := intOf(u["completion_tokens"]) + intOf(u["output_tokens"]) + intOf(u["candidatesTokenCount"]) + intOf(u["outputTokens"])
	if in == 0 && out == 0 {
		p.addUsage(obj(u["tokens"])) // Cohere v2: usage.tokens.{input,output}_tokens
		return
	}
	p.usageIn += in
	p.usageOut += out
}

func intOf(v any) int {
	f, _ := v.(float64)
	return int(f)
}

// --- streams ---------------------------------------------------------------

// isSSE reports whether a response is a Server-Sent Events stream.
func isSSE(contentType string, body []byte) bool {
	if strings.Contains(strings.ToLower(contentType), "text/event-stream") {
		return true
	}
	b := bytes.TrimLeft(bytes.TrimPrefix(body, utf8BOM), " \t\r\n")
	return bytes.HasPrefix(b, []byte("data:")) || bytes.HasPrefix(b, []byte("event:"))
}

// sseEvents returns the data payload of every event. Per the SSE format, the
// data lines of one event are joined with "\n" and a blank line ends it.
func sseEvents(body []byte) [][]byte {
	var events [][]byte
	var cur [][]byte
	flush := func() {
		if len(cur) > 0 {
			events = append(events, bytes.Join(cur, []byte("\n")))
			cur = nil
		}
	}
	for _, line := range bytes.Split(body, []byte("\n")) {
		line = bytes.TrimRight(line, "\r")
		if len(bytes.TrimSpace(line)) == 0 {
			flush()
			continue
		}
		if !bytes.HasPrefix(line, []byte("data:")) {
			continue
		}
		data := line[5:]
		if len(data) > 0 && data[0] == ' ' {
			data = data[1:]
		}
		// A JSON document may be split over several data lines; a new JSON
		// document on a new data line (no blank line) starts a new event.
		if len(cur) > 0 && json.Valid(bytes.Join(cur, []byte("\n"))) {
			flush()
		}
		cur = append(cur, data)
	}
	flush()
	return events
}

// ndjsonEvents splits a newline-delimited JSON stream (Ollama, some gateways).
// ok is false unless every non-empty line is a JSON document.
func ndjsonEvents(body []byte) (events [][]byte, ok bool) {
	for _, line := range bytes.Split(body, []byte("\n")) {
		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			continue
		}
		if !json.Valid(line) {
			return nil, false
		}
		events = append(events, line)
	}
	return events, len(events) > 1
}

// streamCall is a tool call reassembled from stream fragments.
type streamCall struct {
	server, name string
	args         strings.Builder
}

// stream reassembles a streamed response: text deltas are concatenated per
// JSON path, tool-call fragments per call, and complete documents inside the
// stream (JSON-RPC messages, final response objects) are inspected whole.
type stream struct {
	p      *parsed
	text   map[string]*strings.Builder
	order  []string
	calls  map[string]*streamCall
	corder []string
	raw    strings.Builder // data lines that are not JSON
}

func (s *stream) call(key string) *streamCall {
	c, ok := s.calls[key]
	if !ok {
		c = &streamCall{}
		s.calls[key] = c
		s.corder = append(s.corder, key)
	}
	return c
}

func (s *stream) add(path, v string) {
	b, ok := s.text[path]
	if !ok {
		b = &strings.Builder{}
		s.text[path] = b
		s.order = append(s.order, path)
	}
	b.WriteString(v)
}

// parseStream builds a parsed message from stream events.
func parseStream(f Format, events [][]byte) *parsed {
	p := &parsed{format: f, stream: true}
	s := &stream{p: p, text: map[string]*strings.Builder{}, calls: map[string]*streamCall{}}
	for _, data := range events {
		if bytes.Equal(bytes.TrimSpace(data), []byte("[DONE]")) {
			continue
		}
		var ev any
		if json.Unmarshal(data, &ev) != nil || hasDuplicateKeys(data) {
			s.raw.Write(data)
			s.raw.WriteByte('\n')
			continue
		}
		s.event(ev)
	}
	for _, path := range s.order {
		if t := s.text[path].String(); strings.TrimSpace(t) != "" {
			p.leaf(t, s.dir(), "", nil)
		}
	}
	seen := map[string]bool{}
	for _, c := range p.calls {
		b, _ := json.Marshal(c.args)
		seen[c.server+"\x00"+c.tool+"\x00"+string(b)] = true
	}
	for _, key := range s.corder {
		c := s.calls[key]
		if c.name == "" && c.args.Len() == 0 {
			continue
		}
		a := c.args.String()
		b, _ := json.Marshal(parseArgs(a))
		if k := c.server + "\x00" + c.name + "\x00" + string(b); seen[k] {
			continue // also present as a complete call in a final event
		} else {
			seen[k] = true
		}
		p.calls = append(p.calls, toolCall{server: c.server, tool: c.name, args: parseArgs(a)})
		if a != "" {
			p.segments = append(p.segments, segment{dir: domain.DirectionToolCall, text: a})
		}
	}
	if s.raw.Len() > 0 {
		p.segments = append(p.segments, segment{dir: s.dir(), text: s.raw.String()})
	}
	return p
}

func (s *stream) dir() domain.Direction {
	if s.p.format == FormatMCP {
		return domain.DirectionToolResult
	}
	return domain.DirectionResponse
}

func (s *stream) event(ev any) {
	p := s.p
	// Complete JSON-RPC messages (MCP streamable HTTP, A2A streams).
	if len(rpcMessages(ev)) > 0 {
		if p.format != FormatA2A {
			p.format = FormatMCP
		}
		p.responseDoc(ev)
		return
	}
	m := obj(ev)
	if m == nil {
		p.findCalls(ev)
		s.collect(ev, "")
		return
	}
	if mod, ok := str(m["model"]); ok && p.model == "" {
		p.model = mod
	}
	p.addUsage(obj(m["usage"]))
	p.addUsage(obj(m["usageMetadata"]))
	p.addUsage(obj(obj(m["message"])["usage"]))
	if r := obj(m["response"]); r != nil {
		if u := obj(r["usage"]); u != nil {
			p.usageIn, p.usageOut = intOf(u["input_tokens"]), intOf(u["output_tokens"])
		}
	}
	ty, _ := str(m["type"])

	// OpenAI chat chunks: tool-call fragments by choice and call index.
	for _, c := range arr(m["choices"]) {
		cm := obj(c)
		delta := obj(cm["delta"])
		ci := strconv.Itoa(intOf(cm["index"]))
		for _, tc := range arr(delta["tool_calls"]) {
			tm := obj(tc)
			fn := obj(tm["function"])
			sc := s.call("chat/" + ci + "/" + strconv.Itoa(intOf(tm["index"])))
			s.fragment(sc, fn, "name", "arguments")
			p.skipTree(tc)
		}
		if fc := obj(delta["function_call"]); fc != nil {
			s.fragment(s.call("chat/"+ci+"/fc"), fc, "name", "arguments")
			p.skipTree(delta["function_call"])
		}
	}
	// Anthropic: tool_use blocks start with a name; input arrives as JSON deltas.
	idx := strconv.Itoa(intOf(m["index"]))
	if cb := obj(m["content_block"]); cb != nil && callTypes[strOf(cb["type"])] {
		sc := s.call("block/" + idx)
		sc.name, _ = str(cb["name"])
		sc.server, _ = str(cb["server_name"])
		if in := obj(cb["input"]); len(in) > 0 {
			if b, err := json.Marshal(in); err == nil {
				sc.args.Write(b)
			}
		}
		p.skipTree(m["content_block"])
	}
	if d := obj(m["delta"]); d != nil {
		if pj, ok := str(d["partial_json"]); ok {
			s.call("block/" + idx).args.WriteString(pj)
			p.claimSlot(claim{ptrOf(d), "partial_json"})
		}
	}
	// Bedrock ConverseStream: a tool use starts with its name in
	// contentBlockStart; its input arrives as string fragments in
	// contentBlockDelta, both keyed by contentBlockIndex.
	if cbs := obj(m["contentBlockStart"]); cbs != nil {
		if tu := obj(obj(cbs["start"])["toolUse"]); tu != nil {
			sc := s.call("bedrock/" + strconv.Itoa(intOf(cbs["contentBlockIndex"])))
			sc.name, _ = str(tu["name"])
			p.skipTree(cbs["start"])
		}
	}
	if cbd := obj(m["contentBlockDelta"]); cbd != nil {
		if tu := obj(obj(cbd["delta"])["toolUse"]); tu != nil {
			if in, ok := str(tu["input"]); ok {
				s.call("bedrock/" + strconv.Itoa(intOf(cbd["contentBlockIndex"]))).args.WriteString(in)
				p.claimSlot(claim{ptrOf(tu), "input"})
			}
		}
	}
	p.addUsage(obj(obj(m["metadata"])["usage"]))
	// Open Responses: call items by output index; arguments as deltas.
	oi := "out/" + strconv.Itoa(intOf(m["output_index"]))
	if item := obj(m["item"]); item != nil && callTypes[strOf(item["type"])] {
		sc := s.call(oi)
		if n, ok := str(item["name"]); ok && n != "" {
			sc.name = n
		}
		if sv, ok := str(item["server_label"]); ok && sv != "" {
			sc.server = sv
		}
		for _, ak := range []string{"arguments", "input"} {
			if a, ok := str(item[ak]); ok && a != "" {
				sc.args.Reset()
				sc.args.WriteString(a)
			}
		}
		p.skipTree(m["item"])
	}
	if strings.HasSuffix(ty, "arguments.delta") || strings.HasSuffix(ty, "input.delta") {
		if d, ok := str(m["delta"]); ok {
			s.call(oi).args.WriteString(d)
			p.claimSlot(claim{ptrOf(m), "delta"})
		}
	} else if strings.HasSuffix(ty, "arguments.done") || strings.HasSuffix(ty, "input.done") {
		for _, ak := range []string{"arguments", "input"} {
			if a, ok := str(m[ak]); ok && a != "" {
				sc := s.call(oi)
				sc.args.Reset()
				sc.args.WriteString(a)
				p.claimSlot(claim{ptrOf(m), ak})
			}
		}
	}
	// Complete calls inside an event (Gemini functionCall, Ollama tool_calls,
	// a final response object).
	p.findCalls(ev)
	s.collect(ev, "")
}

func strOf(v any) string { s, _ := v.(string); return s }

// fragment appends a tool-call name and argument fragment.
func (s *stream) fragment(sc *streamCall, fn map[string]any, nameKey, argsKey string) {
	if n, ok := str(fn[nameKey]); ok {
		sc.name += n
	}
	switch a := fn[argsKey].(type) {
	case string:
		sc.args.WriteString(a)
	case map[string]any:
		if b, err := json.Marshal(a); err == nil {
			sc.args.Write(b)
		}
	}
}

// collect concatenates every unclaimed string by JSON path, so text split
// over any number of events is inspected as the client will see it.
func (s *stream) collect(v any, path string) {
	p := s.p
	switch t := v.(type) {
	case map[string]any:
		ptr := ptrOf(t)
		if p.skip[ptr] {
			return
		}
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			val, ok := t[k].(string)
			if !ok {
				s.collect(t[k], path+"/"+k)
				continue
			}
			if p.isClaimed(claim{ptr, k}) || isConstant(k, val) {
				continue
			}
			s.add(path+"/"+k, val)
		}
	case []any:
		if len(t) == 0 || p.skip[ptrOf(t)] {
			return
		}
		for i := range t {
			if val, ok := t[i].(string); ok {
				s.add(path+"/"+strconv.Itoa(i), val)
				continue
			}
			s.collect(t[i], path+"/"+strconv.Itoa(i))
		}
	}
}
