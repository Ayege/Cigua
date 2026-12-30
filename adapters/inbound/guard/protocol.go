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
	"cmp"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
)

// Format identifies a wire protocol.
type Format string

// keyFunctionCall is the OpenAI function-call key and Responses item type.
const keyFunctionCall = "function_call"

// keyToolUse holds a Bedrock Converse tool call.
const keyToolUse = "toolUse"

// keyCustom is the type and the key of an OpenAI tool, or a call of one, that
// takes free text instead of arguments.
const keyCustom = "custom"

// keyDocument is a document block type (Anthropic, Bedrock Converse) and
// a Cohere citation source's type and field.
const keyDocument = "document"

// contentTypeJSON is the media type of a JSON body or event payload.
const contentTypeJSON = "application/json"

const (
	FormatChatCompletions Format = "openai.chat"        // POST /v1/chat/completions
	FormatResponses       Format = "openresponses"      // POST /v1/responses (Open Responses, AAIF)
	FormatAnthropic       Format = "anthropic.messages" // POST /v1/messages
	FormatMCP             Format = "mcp"                // JSON-RPC 2.0 Model Context Protocol (AAIF)
	FormatA2A             Format = "a2a"                // JSON-RPC 2.0 Agent2Agent (AAIF)
	FormatJSON            Format = "json"               // any other JSON API: every string is inspected
	FormatText            Format = "text"               // anything else: whole body as text
)

// MaxJSONDepth bounds how deeply objects and arrays nest in a JSON document
// the guard reads (SEC-04). No API the guard knows comes near it, the
// walkers recurse once per level, and encoding/json alone allows 10,000.
const MaxJSONDepth = 128

// Parse errors that always fail closed: the guard and the upstream could read
// such a body differently, so it is never forwarded.
var (
	errDuplicateKey = errors.New("ambiguous JSON: duplicate object key")
	errMalformed    = errors.New("malformed JSON body")
	errEnvelope     = errors.New("ambiguous JSON-RPC message")
	errWideJSON     = errors.New("JSON body in UTF-16 or UTF-32, not UTF-8")
	errDepth        = errors.New("JSON nested deeper than " + strconv.Itoa(MaxJSONDepth) + " levels")
)

// fatalJSON reports a decode error that refuses the whole message wherever
// the JSON sits (a body, a stream event, a frame, tool-call arguments): a
// repeated key, which readers resolve differently, or nesting past the
// budget, which the guard does not walk. Neither is ever read as text.
func fatalJSON(err error) bool {
	return errors.Is(err, errDuplicateKey) || errors.Is(err, errDepth)
}

// tooDeep reports whether b nests objects and arrays deeper than
// MaxJSONDepth. Brackets inside strings do not count. It scans bytes, so it
// also bounds input that is not valid JSON before any decoder recurses.
func tooDeep(b []byte) bool {
	depth := 0
	for i := 0; i < len(b); i++ {
		switch c := b[i]; {
		case c == '"':
			end, _ := stringEnd(b, i)
			if end < 0 {
				return false // cut short inside a string
			}
			i = end
		case c == '{' || c == '[':
			if depth++; depth > MaxJSONDepth {
				return true
			}
		case (c == '}' || c == ']') && depth > 0:
			depth--
		}
	}
	return false
}

// roleSystem marks trusted developer instructions.
const roleSystem = "system"

// segment is one inspectable string inside a JSON document.
type segment struct {
	dir  domain.Direction
	role string // "system" for trusted developer instructions, else ""
	text string
	set  func(string) // writes a replacement back into the document
	// source is the part kind for the text of a part: what an extractor
	// read from it, and its bytes as written when they are text too
	// (ofPart). All of one kind are inspected together, so one instruction
	// seen both ways is one detection.
	source string
	// hidden marks extracted text that is invisible when rendered.
	hidden bool
	// ofPart is 1 + the index of the part whose bytes this text is, as
	// written; 0 for text that is no part's. extractParts gives it the
	// part's kind.
	ofPart int
	// origin is a fact for information-flow control, not part of the
	// grouping: domain.OriginModel for assistant history in a request,
	// domain.OriginDefinition for tool definitions, domain.OriginUnknown for
	// a prompt's text whose author the request does not name.
	origin string
	// answer marks text of the result member of one JSON-RPC reply, not of
	// an error, a batch or a message the server started.
	answer bool
	// result is the call a tool result answers, when its text says.
	result callRef
}

// toolCall is a tool invocation found in traffic.
type toolCall struct {
	server, tool string
	id           string // the provider's id of the call, when it gives one
	args         map[string]any
	hosted       bool // a provider-run tool the request offers
}

// claim identifies one string slot (map key or slice index) in the document.
type claim struct {
	ptr uintptr
	key string
}

// parsed is a decoded message.
type parsed struct {
	// result is the call the walk is inside the result of, names the tools
	// of the document's call ids (read once, when first needed), and
	// sensitive the text of the calls' arguments that detectors reported as
	// sensitive data.
	result       callRef
	names        map[string]string
	sensitive    []string
	sensitiveAll bool
	format       Format
	doc          any
	segments     []segment
	calls        []toolCall
	// allowed are the calls the policy let through, and answered reports
	// the result, not an error, of one JSON-RPC reply (recordOrder).
	allowed  []domain.ToolCall
	answered bool
	// definitions are the tool definitions the message gives the agent.
	definitions []domain.ToolDefinition
	model       string
	stream      bool
	rpcID       any  // JSON-RPC id for error replies
	batch       bool // JSON-RPC batch: the error reply is an array
	rpcIDs      []any
	usageIn     int
	usageOut    int
	// usageCacheRead and usageCacheWrite are the tokens of usageIn read
	// from and written to the provider's prompt cache.
	usageCacheRead, usageCacheWrite int
	// a2aRefs are the A2A contexts and tasks the document names;
	// a2aListed those a ListTasks reply lists, checked but not bound.
	a2aRefs, a2aListed []domain.A2ARef
	// reasoning are the encrypted reasoning items the document carries,
	// once each.
	reasoning     []domain.ReasoningItem
	reasoningSeen map[domain.ReasoningItem]bool
	// previousResponse and providerConversation are the provider-held
	// conversation a Responses request continues; replyID is a Responses
	// reply's id.
	previousResponse, providerConversation, replyID string
	// parts are images, audio and files found in the document. They are
	// turned into text by the extractor pre-pass (ADR-0014) and inspected
	// like any other text; remote references are never fetched (SEC-05).
	parts []domain.Part
	// unread says, by part index, why the guard could not read the markup
	// of an HTML part whole (readMarkup).
	unread map[int]string

	claimed map[claim]bool
	skip    map[uintptr]bool // containers already turned into one segment
	// origin is the origin of the strings being walked (walkOpts.origin).
	origin string
	// answer is set while the result of one JSON-RPC reply is walked
	// (segment.answer).
	answer bool
	// argsErr is set when a call's arguments string repeats a key or nests
	// too deeply (ambiguousArgs): the message is refused.
	argsErr error
	// fields are the lower-cased names of a form body's fields and parts,
	// for the MCP rule on tokens in the body.
	fields map[string]bool
}

// DetectFormat picks the protocol from the body and the path. A JSON-RPC
// body is MCP or A2A on every path: the tool-call policy and the reply shape
// follow what the server will read, not the path the client chose.
func DetectFormat(path string, body []byte) Format {
	return formatOf(path, body, peekJSON(body))
}

// formatOf is DetectFormat for a body decoded into doc (nil: not JSON).
func formatOf(path string, body []byte, doc any) Format {
	if msgs := rpcClaims(doc); len(msgs) > 0 {
		if strings.Contains(normPath(path), "a2a") {
			return FormatA2A
		}
		for _, m := range msgs {
			if isA2AMessage(m) {
				return FormatA2A
			}
		}
		return FormatMCP
	}
	if f, ok := routeFormat(path); ok && (f != FormatJSON || looksJSON(body)) {
		return f // a provider path (catalog/providers.yaml)
	}
	if !looksJSON(body) {
		return FormatText
	}
	return FormatJSON
}

// peekJSON decodes the first JSON value of body the way a lenient server
// does: after a byte order mark, whatever follows the value. nil: none.
func peekJSON(body []byte) any {
	if !looksJSON(body) || tooDeep(body) {
		return nil
	}
	var doc any
	if json.NewDecoder(bytes.NewReader(bytes.TrimPrefix(body, utf8BOM))).Decode(&doc) != nil {
		return nil
	}
	return doc
}

var utf8BOM = []byte{0xEF, 0xBB, 0xBF}

// looksJSON reports whether the body starts like a JSON object or array.
func looksJSON(body []byte) bool {
	b := bytes.TrimLeft(bytes.TrimPrefix(body, utf8BOM), " \t\r\n")
	return len(b) > 0 && (b[0] == '{' || b[0] == '[')
}

// jsonrpcMember names the version member of a JSON-RPC 2.0 message.
const jsonrpcMember = "jsonrpc"

// rpcMessages returns the JSON-RPC messages in doc: a single object or a
// batch array (allowed by JSON-RPC 2.0 and by MCP 2025-03-26 servers).
func rpcMessages(doc any) []map[string]any {
	var out []map[string]any
	for _, e := range docMessages(doc) {
		if m := obj(e); m != nil {
			if _, ok := m[jsonrpcMember]; ok {
				out = append(out, m)
			}
		}
	}
	return out
}

// rpcClaims returns the objects of doc (one message or a batch) that have a
// "jsonrpc" member, by hasMember.
func rpcClaims(doc any) []map[string]any {
	var out []map[string]any
	for _, e := range docMessages(doc) {
		if m := obj(e); m != nil && hasMember(m, jsonrpcMember) {
			out = append(out, m)
		}
	}
	return out
}

// unversionedCall reports a document (one message or a batch) with an
// object that names a method but has no "jsonrpc" member, both by
// hasMember: a JSON-RPC request to a server that does not check the
// version.
func unversionedCall(doc any) bool {
	for _, e := range docMessages(doc) {
		if m := obj(e); m != nil && hasMember(m, "method") && !hasMember(m, jsonrpcMember) {
			return true
		}
	}
	return false
}

// docMessages returns the messages of doc: the object itself, or the
// elements of a batch array.
func docMessages(doc any) []any {
	if m := obj(doc); m != nil {
		return []any{m}
	}
	return arr(doc)
}

// hasMember reports whether m has a member named name, without case, as
// decoders that match member names that way (Go's encoding/json) read it.
func hasMember(m map[string]any, name string) bool {
	for k := range m {
		if strings.EqualFold(k, name) {
			return true
		}
	}
	return false
}

// rpcKeys are the members of a JSON-RPC 2.0 message.
var rpcKeys = map[string]bool{"jsonrpc": true, "id": true, "method": true, "params": true, "result": true, "error": true}

// rpcEnvelope checks a document that claims to be JSON-RPC: every message
// must be one the guard and every server read alike. A loose envelope would
// let a client move a body between the JSON-RPC and the model reading.
func rpcEnvelope(doc any) error {
	for _, e := range docMessages(doc) {
		m := obj(e)
		if m == nil {
			return errEnvelope
		}
		for k := range m {
			if !rpcKeys[k] {
				return errEnvelope
			}
		}
		_, hasMethod := m["method"]
		_, isRequest := m["method"].(string)
		_, hasResult := m["result"]
		_, hasError := m["error"]
		if m[jsonrpcMember] != "2.0" || hasMethod != isRequest || (!hasMethod && !hasResult && !hasError) {
			return errEnvelope
		}
		if m["method"] != "tools/call" {
			continue
		}
		// The tool policy decides on params.name: it must be there, once.
		params := obj(m["params"])
		if name, _ := str(params["name"]); name == "" {
			return errEnvelope
		}
		for k := range params {
			if (k != "name" && strings.EqualFold(k, "name")) || (k != "arguments" && strings.EqualFold(k, "arguments")) {
				return errEnvelope
			}
		}
	}
	return nil
}

func str(v any) (string, bool) { s, ok := v.(string); return s, ok }

func obj(v any) map[string]any { m, _ := v.(map[string]any); return m }

func arr(v any) []any { a, _ := v.([]any); return a }

func ptrOf(v any) uintptr { return reflect.ValueOf(v).Pointer() }

// hasDuplicateKeys reports whether any object in the JSON document repeats a
// key, or has a key with a NUL. Parsers disagree on which value wins, so
// such a body is refused. Keys compare as decoded, protocol keys under Go's
// case folding (protocolKey). The bytes are read once, without a decoder,
// since every stream event goes through here: a key written without
// escapes in ASCII is compared in place, any other is decoded first, and an
// object keeps its keys in a list until it has more than dupListMax. A
// typical event allocates nothing. On bytes that are not valid JSON it
// reports the repeats it still finds; the decoder refuses such bytes anyway.
func hasDuplicateKeys(body []byte) bool {
	// The open objects and arrays, and the keys of the open objects,
	// innermost last. Kept in local arrays until they grow past them.
	var framesBuf [16]dupFrame
	var keysBuf [32]dupKey
	frames, keys := framesBuf[:0], keysBuf[:0]
	for i := 0; i < len(body); i++ {
		var top *dupFrame
		if n := len(frames); n > 0 {
			top = &frames[n-1]
		}
		switch c := body[i]; c {
		case '{', '[':
			frames = append(frames, dupFrame{object: c == '{', wantKey: c == '{', first: len(keys)})
		case '}', ']':
			if top != nil {
				keys = keys[:top.first]
				frames = frames[:len(frames)-1]
			}
		case ',':
			if top != nil && top.object {
				top.wantKey = true
			}
		case '"':
			end, plain := stringEnd(body, i)
			if end < 0 {
				return false // cut short
			}
			if top != nil && top.object && top.wantKey {
				k, ok := readKey(body[i:end+1], plain)
				if !ok {
					return false // a key that does not decode
				}
				if bytes.IndexByte(k.raw, 0) >= 0 {
					return true // "name\u0000": some parsers stop at NUL and read "name"
				}
				var dup bool
				if keys, dup = top.add(keys, k); dup {
					return true
				}
				top.wantKey = false
			}
			i = end
		}
	}
	return false
}

type dupFrame struct {
	object, wantKey bool
	first           int             // index in the key list of the object's first key
	set             map[string]bool // the object's keys, once it has more than dupListMax
}

const dupListMax = 16

// dupKey is a key as it compares: raw is the decoded key, and proto the
// protocol key it folds to, or "".
type dupKey struct {
	raw   []byte
	proto string
}

func (k dupKey) is(o dupKey) bool {
	if k.proto != "" || o.proto != "" {
		return k.proto == o.proto
	}
	return bytes.Equal(k.raw, o.raw)
}

func (k dupKey) String() string {
	if k.proto != "" {
		return k.proto
	}
	return string(k.raw)
}

// add records a key of the object f, whose keys are the list keys holds
// from f.first, and reports whether the object already has it.
func (f *dupFrame) add(keys []dupKey, k dupKey) ([]dupKey, bool) {
	if f.set != nil {
		s := k.String()
		dup := f.set[s]
		f.set[s] = true
		return keys, dup
	}
	for _, o := range keys[f.first:] {
		if o.is(k) {
			return keys, true
		}
	}
	keys = append(keys, k)
	if len(keys)-f.first > dupListMax {
		f.set = make(map[string]bool, 2*dupListMax)
		for _, o := range keys[f.first:] {
			f.set[o.String()] = true
		}
		keys = keys[:f.first]
	}
	return keys, false
}

// stringEnd returns the index of the quote that closes the JSON string that
// opens at body[i], or -1, and whether the string is plain: no escape and
// only ASCII.
func stringEnd(body []byte, i int) (int, bool) {
	plain := true
	for j := i + 1; j < len(body); j++ {
		switch c := body[j]; {
		case c == '"':
			return j, plain
		case c == '\\':
			plain = false
			j++
		case c >= utf8.RuneSelf:
			plain = false
		}
	}
	return -1, false
}

// readKey returns the key a quoted JSON string is. A string with escapes or
// bytes outside ASCII is decoded as encoding/json decodes it (a byte that is
// not UTF-8 is U+FFFD); ok is false when it does not decode.
func readKey(quoted []byte, plain bool) (dupKey, bool) {
	raw := quoted[1 : len(quoted)-1]
	if !plain {
		var s string
		if json.Unmarshal(quoted, &s) != nil {
			return dupKey{}, false
		}
		raw = []byte(s)
	}
	return dupKey{raw: raw, proto: protocolKey(raw)}, true
}

// protocolKeys are field names that clients decode into structs, in lower
// case. Go's encoding/json matches them case-insensitively (also folding
// U+017F to s and U+212A to k), with the last match winning, so a case
// variant of one is a duplicate. Other keys are compared exactly:
// user data may hold both "id" and "ID".
var protocolKeys = func() map[string]string {
	m := map[string]string{}
	add := func(k string) { k = strings.ToLower(k); m[k] = k }
	for k := range structuralKeys {
		add(k)
	}
	for _, k := range []string{"params", "name", "arguments", "input", "args", "result", "error",
		"messages", "message", "content", "contents", "parts", "text", "tools", "tool_calls",
		roleFunction, keyFunctionCall, "functionCall", keyToolUse, keyCustom, "output", "choices",
		"delta", "system", "prompt", "instructions", "action", "operation", "candidates"} {
		add(k)
	}
	return m
}()

// protocolKey returns the protocol key that k folds to, or "". An ASCII key
// is lower-cased in place, so the lookup allocates nothing.
func protocolKey(k []byte) string {
	var buf [32]byte
	if len(k) <= len(buf) && isASCII(k) {
		for i, c := range k {
			if 'A' <= c && c <= 'Z' {
				c += 'a' - 'A'
			}
			buf[i] = c
		}
		return protocolKeys[string(buf[:len(k)])]
	}
	return protocolKeys[strings.ToLower(strings.Map(func(r rune) rune {
		if r == '\u017f' { // LATIN SMALL LETTER LONG S folds to s
			return 's'
		}
		return r
	}, string(k)))]
}

func isASCII(b []byte) bool {
	for _, c := range b {
		if c >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

// decodeJSON decodes a JSON body, refusing malformed, ambiguous and too
// deeply nested documents.
func decodeJSON(body []byte) (any, error) {
	var doc any
	if err := decodeNumbers(body, &doc); errors.Is(err, errDepth) {
		return nil, err
	} else if err != nil {
		return nil, errMalformed
	}
	if hasDuplicateKeys(body) {
		return nil, errDuplicateKey
	}
	return doc, nil
}

// structural keys hold protocol constants, not content, in a provider's
// envelope. Only a constant (isConstant) under one of them is skipped, so
// the key cannot hide text, and never in a strict walk (walkOpts.strict) or
// a format with no envelope (strictFormat), where the keys are a tool's, an
// agent's or an unknown API's own fields.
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

// strictFormat reports a format with no provider envelope: an unknown JSON
// API, where no key has a known meaning, so every string is inspected,
// short structural ones included, buffered or streamed.
func strictFormat(f Format) bool { return f == FormatJSON }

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
	"computer_call_output": true, "local_shell_call_output": true,
}

// isResultType reports a block type that holds what a tool returned: one of
// resultTypes or any Anthropic server-tool result (web_search_tool_result,
// bash_code_execution_tool_result, tool_search_tool_result, ...), so a
// server tool added later is never read as the model's text.
func isResultType(ty string) bool {
	return resultTypes[ty] || strings.HasSuffix(ty, "_tool_result")
}

// resultKeys hold what a tool returned, keyed by the field that wraps it:
// Gemini parts {functionResponse: {name, response}}, Bedrock Converse
// content blocks {toolResult: {toolUseId, content}}.
var resultKeys = map[string]bool{"functionResponse": true, "function_response": true, "toolResult": true}

// modelItemTypes are OpenAI Responses items the model wrote. In request
// history they carry no role.
var modelItemTypes = map[string]bool{
	keyFunctionCall: true, "custom_tool_call": true, "mcp_call": true, "reasoning": true,
	"local_shell_call": true, "shell_call": true, "computer_call": true, "apply_patch_call": true,
	"web_search_call": true, "file_search_call": true, "code_interpreter_call": true,
	"image_generation_call": true, "mcp_approval_request": true,
}

// namelessCallTypes are OpenAI Responses calls of built-in tools that run
// on the client and carry no name: policy sees them under the tool type.
var namelessCallTypes = map[string]string{
	"local_shell_call": "local_shell", "shell_call": "shell",
	"computer_call": "computer", "apply_patch_call": "apply_patch",
}

// call block types: {type, name, arguments|input} tool invocations.
var callTypes = map[string]bool{
	"tool_use": true, "server_tool_use": true, "mcp_tool_use": true,
	keyFunctionCall: true, "mcp_call": true, "custom_tool_call": true,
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
// inlineData.mimeType, a Bedrock block's format): such a string may be a
// payload at any length.
func (p *parsed) leafTyped(s string, dir domain.Direction, role, mediaType string, set func(string)) {
	if strings.TrimSpace(s) == "" {
		return
	}
	b, mt, isBlob := decodeBlob(s, mediaType != "")
	if !isBlob {
		p.segments = append(p.segments, segment{dir: dir, role: role, text: s, set: set, origin: p.origin, answer: p.answer, result: p.result})
		return
	}
	if mt == "" || mt[0] == ';' {
		mt = mediaType + mt // a data: URL that names no type, perhaps a charset
	}
	if !p.addDecoded(dir, role, mt, b) && (len(b) == 0 || len(s) < blobMin && !knownFormat(b)) {
		// Decoding as base64 does not prove a payload: a string that does
		// not decode (a data: URL whose payload is not base64), or a short
		// one whose bytes are neither text nor a format a sniffer knows, is
		// inspected as written too. The guard cannot tell text from
		// payload there, so nothing is written back.
		p.segments = append(p.segments, segment{dir: dir, role: role, text: s, origin: p.origin, answer: p.answer, result: p.result})
	}
}

// markup reports a part that is HTML: declared text/html or
// application/xhtml+xml, or bytes that sniff as HTML under no label, a
// binary one or text/plain (app.SniffMediaType keeps another text type,
// JSON or XML as declared). A reader renders it, so an element a style hides is
// in the text it reads: only an extractor that parses HTML tells hidden text
// from visible (CG-PI-005).
func markup(data []byte, mediaType string) bool {
	return domain.IsHTML(app.SniffMediaType(data, mediaType))
}

// knownFormat reports bytes a content sniffer recognizes as a binary file
// format (an image, audio, video, a font, a PDF, an archive): not unknown
// binary, and not text (plain, HTML, XML), which a reader reads as text.
func knownFormat(b []byte) bool {
	mt, _, _ := strings.Cut(http.DetectContentType(b), ";")
	return mt != "application/octet-stream" && !strings.HasPrefix(mt, "text/")
}

// addDecoded adds decoded bytes and reports whether they are text (UTF-8).
// mediaType is the declared type, with its parameters.
// Text is inspected as text, anything else is a part for the extractors,
// and text under a binary media type, or in a binary format a sniffer
// knows, is both, so a label neither hides text from the detectors nor
// keeps a document (an SVG, an ASCII PDF, an image with long text chunks)
// from its extractor. HTML (markup) is both too: its hidden
// elements are an extractor's to find, and readMarkup says whether the
// detectors read all of it without one. Bytes that are UTF-16 or UTF-32 text as
// wideText reads them are a part whose text is inspected decoded;
// they are not reported as text, so the callers that read bytes of no known
// format as written still do. Decoded bytes cannot be written back in
// place: no setter, so a redaction of them becomes a block.
func (p *parsed) addDecoded(dir domain.Direction, role, mediaType string, data []byte) bool {
	declared, _, _ := strings.Cut(mediaType, ";")
	declared = strings.TrimSpace(declared)
	text, html := isText(data), markup(data, mediaType)
	part := !text || binaryMedia(declared) || knownFormat(data) || html
	seg := segment{dir: dir, role: role, text: string(data), origin: p.origin, result: p.result}
	unread := ""
	if html {
		var asRead string
		if asRead, unread = readMarkup(data, mediaType); text && unread == "" {
			seg.text = asRead
		}
	}
	if part {
		seg.ofPart = len(p.parts) + 1 // the part added below
	}
	if text {
		p.segments = append(p.segments, seg)
	} else if wide, ok := wideText(data); ok {
		// UTF-16 or UTF-32 text is text to a reader that detects it.
		seg.text = wide
		p.segments = append(p.segments, seg)
	}
	if part {
		if len(data) == 0 {
			data = nil // nothing to extract: unresolved ("empty part")
		}
		if unread != "" {
			if p.unread == nil {
				p.unread = map[int]string{}
			}
			p.unread[len(p.parts)] = unread
		}
		p.addPart(domain.Part{Direction: dir, Role: role, MediaType: declared, Data: data, Read: html && unread == ""})
	}
	return text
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

// blobMin is the length from which an untyped base64 string is a payload.
// A shorter one is text unless a sibling field declares a media type, and
// even then, when its bytes are neither text nor a known format, it is
// inspected as written too (leafTyped).
const blobMin = 512

// decodeBlob recognizes data: URLs and base64 payloads: long ones anywhere,
// any length when typed (a sibling field declares a media type). It returns
// the decoded bytes and the media type of a data: URL, with its parameters.
func decodeBlob(s string, typed bool) (data []byte, mediaType string, isBlob bool) {
	payload := s
	if strings.HasPrefix(s, "data:") {
		head, rest, found := strings.Cut(s, ",")
		if !found || !strings.HasSuffix(strings.ToLower(head), ";base64") {
			return nil, "", false // textual data: URL, inspected as is
		}
		mediaType = strings.ToLower(strings.TrimSuffix(strings.TrimPrefix(head, "data:"), ";base64"))
		payload = rest
	} else if (!typed && len(s) < blobMin) || len(s) < 8 || strings.ContainsAny(s, " \t") {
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
// hold remote references, which are never fetched (SEC-05). mediaBlocks
// name media blocks, with the part kind the name gives ("" when only the
// media type tells).
var (
	mediaTypeKeys = []string{"mimeType", "mime_type", "media_type", "mediaType", "content_type"}
	payloadKeys   = map[string]bool{"data": true, "blob": true, "bytes": true, "file_data": true, "image_data": true}
	refKeys       = map[string]bool{"url": true, "image_url": true, "file_url": true, "fileUri": true, "file_uri": true, "uri": true, "audio_url": true}
	mediaBlocks   = map[string]domain.PartKind{"image": domain.PartImage, "image_url": domain.PartImage, "input_image": domain.PartImage,
		keyDocument: domain.PartDocument, "input_audio": domain.PartAudio, "audio": domain.PartAudio,
		"input_file": "", "file": "", "video": "", "inlineData": "", "fileData": "", "inline_data": "", "file_data": ""}
)

// mediaContext reports whether map m describes a media part, the media type
// it declares, and the part kind its block names.
func mediaContext(m map[string]any, parentKey string) (bool, string, domain.PartKind) {
	mt := ""
	for _, k := range mediaTypeKeys {
		if v, ok := str(m[k]); ok && v != "" {
			mt = strings.ToLower(v)
			break
		}
	}
	if f, ok := str(m["format"]); ok && mt == "" {
		switch {
		case parentKey == "input_audio" || m["type"] == "input_audio":
			mt = "audio/" + strings.ToLower(f) // OpenAI input_audio {data, format: wav|mp3}
		case converseKinds[parentKey] && obj(m["source"]) != nil:
			mt = converseType(parentKey, strings.ToLower(f))
		}
	}
	ty, _ := str(m["type"])
	kind, _ := str(m["kind"])
	media, pk := mt != "", domain.PartKind("")
	for _, name := range []string{ty, kind, parentKey} {
		if k, ok := mediaBlocks[name]; ok {
			media, pk = true, cmp.Or(pk, k)
		}
	}
	return media, mt, pk
}

// Bedrock Converse media blocks name a format, not a media type:
// {image|document|video|audio: {format, source: {bytes | s3Location: {uri}}}}.
var (
	converseKinds = map[string]bool{"image": true, keyDocument: true, "video": true, "audio": true}
	converseTypes = map[string]string{
		"jpg": "image/jpeg", "mov": "video/quicktime", "mkv": "video/x-matroska", "three_gp": "video/3gpp",
		"pdf": "application/pdf", "csv": "text/csv", "html": "text/html", "txt": "text/plain", "md": "text/markdown",
		"doc": "application/msword", "docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
		"xls": "application/vnd.ms-excel", "xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
	}
)

// converseType returns the media type of a Converse block of this kind and
// format. A document format the guard does not know is a file of no type.
func converseType(kind, format string) string {
	if mt, ok := converseTypes[format]; ok {
		return mt
	}
	if kind == keyDocument {
		return "application/octet-stream"
	}
	return kind + "/" + format
}

// resourceContents reports MCP resource contents ({uri, mimeType, blob} or
// {uri, mimeType, text}): the content is there, and the uri every such
// object must carry only names it. A link without content stays a reference.
func resourceContents(m map[string]any) bool {
	blob, _ := str(m["blob"])
	text, _ := str(m["text"])
	return strings.TrimSpace(blob) != "" || strings.TrimSpace(text) != ""
}

// isRef reports a remote reference value.
func isRef(s string) bool {
	i := strings.Index(s, "://")
	return i > 0 && i < 12 && !strings.ContainsAny(s, " \n")
}

// isText reports whether b is made almost entirely of printable characters
// and white space (so images, audio and archives are not passed to text
// detectors). It reads b as a lenient UTF-8 reader does: Go's encoding/json,
// the WHATWG TextDecoder and Python's errors="replace" read a byte that is
// not valid UTF-8 as U+FFFD and go on, so text with a few such bytes is
// still text. Each such byte counts as not printable.
//
// Every decoded payload goes through here, images included, so it stops
// once more than a tenth of the characters b can hold (one per byte) are
// not printable: no rest of b could make it text.
func isText(b []byte) bool {
	n, bad := 0, 0
	for rest := b; len(rest) > 0; n++ {
		if c := rest[0]; c < utf8.RuneSelf {
			rest = rest[1:]
			if ' ' <= c && c < 0x7f || '\t' <= c && c <= '\r' { // unicode.IsPrint or IsSpace in ASCII
				continue
			}
		} else {
			r, size := utf8.DecodeRune(rest)
			rest = rest[size:]
			if (r != utf8.RuneError || size > 1) && (unicode.IsPrint(r) || unicode.IsSpace(r)) {
				continue
			}
		}
		if bad++; bad*10 > len(b) {
			return false
		}
	}
	return n > 0 && bad*10 <= n
}

// wideEncoding tells whether a reader reads b as UTF-32 or UTF-16 text, as
// Python's json.loads (json.detect_encoding) and Jackson tell it (RFC 4627
// §3): by a byte order mark, or by NUL bytes among the first four bytes,
// and in a body of two or three bytes among the first two (Jackson; Python
// reads a three-byte body as UTF-8). width is 4 or 2, and 0 for neither;
// big is the byte order; skip is the length of the byte order mark.
func wideEncoding(b []byte) (width int, big bool, skip int) {
	switch {
	case bytes.HasPrefix(b, []byte{0, 0, 0xFE, 0xFF}):
		return 4, true, 4
	case bytes.HasPrefix(b, []byte{0xFF, 0xFE, 0, 0}):
		return 4, false, 4
	case bytes.HasPrefix(b, []byte{0xFE, 0xFF}):
		return 2, true, 2
	case bytes.HasPrefix(b, []byte{0xFF, 0xFE}):
		return 2, false, 2
	case len(b) >= 4 && b[0] == 0:
		if b[1] != 0 {
			return 2, true, 0
		}
		return 4, true, 0
	case len(b) >= 4 && b[1] == 0:
		if b[2] != 0 || b[3] != 0 {
			return 2, false, 0
		}
		return 4, false, 0
	case len(b) >= 2 && (b[0] == 0 || b[1] == 0):
		return 2, b[0] == 0, 0
	}
	return 0, false, 0
}

// wideText decodes b when a reader would read it as UTF-32 or UTF-16 text
// (wideEncoding). It reports whether the result is text: a code unit that
// is no character (a lone surrogate in UTF-16, a value past U+10FFFF in
// UTF-32) counts as one that is not printable, and a trailing partial unit
// is dropped.
func wideText(b []byte) (string, bool) {
	width, big, skip := wideEncoding(b)
	if width == 0 {
		return "", false
	}
	units := make([]uint32, 0, (len(b)-skip)/width)
	for i := skip; i+width <= len(b); i += width {
		var u uint32
		for j := range width {
			k := i + j
			if big {
				u = u<<8 | uint32(b[k])
			} else {
				u |= uint32(b[k]) << (8 * j)
			}
		}
		units = append(units, u)
	}
	var out strings.Builder
	bad := 0
	for i := 0; i < len(units); i++ {
		r := rune(units[i])
		if width == 2 && utf16.IsSurrogate(r) {
			if i+1 < len(units) {
				if d := utf16.DecodeRune(r, rune(units[i+1])); d != utf8.RuneError {
					out.WriteRune(d)
					i++
					continue
				}
			}
			r = utf8.RuneError
		}
		if !utf8.ValidRune(r) || r == utf8.RuneError {
			bad++
		}
		out.WriteRune(r)
	}
	text := out.String()
	return text, len(units) > 0 && bad*10 <= len(units) && isText([]byte(text))
}

// walkOpts configures a document walk.
type walkOpts struct {
	// request applies role and result-block rules (who wrote the text).
	request bool
	// strict inspects every string, including short structural ones:
	// unknown JSON APIs and JSON-RPC documents, where no key has a known
	// meaning, and everything below the object that holds a tool result.
	// Only the provider's own envelope skips its constants.
	strict bool
	// result is set inside a tool result: what a tool returned is data, so
	// no key below changes its direction or role, and the objects below the
	// one that holds it are walked strict.
	result bool
	// authored is set below an object with a role: a role further down can
	// lower the trust (a tool result) but never raise it to system.
	authored bool
	// media is set inside the source of a media block (Anthropic and
	// Bedrock {source: {...}}): payloads and references there are the
	// block's, of mediaType and mediaKind when they declare none.
	media     bool
	mediaType string
	mediaKind domain.PartKind
	// origin is set below assistant history (domain.OriginModel), inside
	// tool definitions (domain.OriginDefinition) and where no message with a
	// known role names the author (domain.OriginUnknown).
	origin string
	// schema is set inside the JSON Schema of a tool definition, where the
	// type names (schemaTypes) are not text.
	schema bool
}

// schemaKeys hold the JSON Schema of a tool's arguments or result.
var schemaKeys = map[string]bool{"inputSchema": true, "input_schema": true, "parameters": true, "outputSchema": true}

// schemaTypes are the values JSON Schema gives the keyword type. A tool
// definition repeats them for every argument; read as text beside the
// description, they lower a classifier's score for an instruction hidden in it.
// Any other value of type is inspected.
var schemaTypes = map[string]bool{
	"string": true, "number": true, "integer": true, "boolean": true, "object": true, "array": true, "null": true,
}

// walk adds a segment for every unclaimed string under v.
func (p *parsed) walk(v any, dir domain.Direction, role string, o walkOpts) {
	if s, ok := v.(string); ok {
		// A document (or stream event) that is one JSON string: a client
		// reads it, so it is text. It has no slot to write back into, so a
		// redaction of it becomes a block (FuzzCanaryReply).
		p.leaf(s, dir, role, nil)
		return
	}
	p.walkIn(v, dir, role, o, "")
}

// walkIn is walk with the key under which v sits (media part detection).
func (p *parsed) walkIn(v any, dir domain.Direction, role string, o walkOpts, parentKey string) {
	prev, prevResult := p.origin, p.result
	defer func() { p.origin, p.result = prev, prevResult }()
	p.origin = o.origin
	switch t := v.(type) {
	case map[string]any:
		ptr := ptrOf(t)
		if p.skip[ptr] {
			return
		}
		p.enterResult(t, parentKey)
		media, mediaType, mediaKind := mediaContext(t, parentKey)
		if o.media {
			media = true
			mediaType, mediaKind = cmp.Or(mediaType, o.mediaType), cmp.Or(mediaKind, o.mediaKind)
		}
		for _, k := range []string{"inputSchema", "input_schema", "parameters"} {
			if _, def := t[k]; def {
				p.claimToolName(t) // a tool definition: its name is an identifier
				if !o.result {
					o.origin = domain.OriginDefinition
				}
				break
			}
		}
		if o.request && !o.result {
			ty, _ := str(t["type"])
			r, hasRole := str(t["role"])
			switch {
			case isResultType(ty), resultKeys[parentKey], hasRole && (r == "tool" || r == "function"):
				dir, role, o.result, o.origin = domain.DirectionToolResult, "", true, ""
			case !hasRole && modelItemTypes[ty]:
				// Responses history items without a role (calls, reasoning)
				// are the model's: an origin fact, so their text never
				// explains a value.
				dir, role, o.origin = domain.DirectionPrompt, "", domain.OriginModel
			case hasRole && (r == "system" || r == "developer") && !o.authored:
				dir, role, o.origin = domain.DirectionPrompt, roleSystem, ""
			case hasRole:
				// user, assistant history, any role the guard does not
				// know and a system role below another author: untrusted
				// prompt content. Assistant history is the model's own
				// text: an origin fact, so it never explains a value. A
				// role inside another author's message is that author's text.
				dir, role = domain.DirectionPrompt, ""
				if origin := roleOrigin(r); !o.authored || origin == domain.OriginModel {
					o.origin = origin
				}
			}
			o.authored = o.authored || hasRole
		}
		p.origin = o.origin
		if o.schema {
			p.claimRequired(t)
		}
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			s, ok := t[k].(string)
			if !ok {
				co := o
				co.media, co.mediaType, co.mediaKind = media && (o.media || k == "source"), mediaType, mediaKind
				co.strict = o.strict || o.result
				co.schema = o.schema || schemaKeys[k]
				p.walkIn(t[k], dir, role, co, k)
				continue
			}
			c := claim{ptr, k}
			if p.isClaimed(c) || (!o.strict && isConstant(k, s)) || (o.schema && k == "type" && schemaTypes[s]) {
				continue
			}
			p.claimSlot(c)
			if media && refKeys[k] && isRef(s) && (k != "uri" || p.format != FormatMCP || !resourceContents(t)) {
				// A remote image or file: never fetched, so unresolved. The
				// URL itself is still inspected as text. With no declared
				// type, the block names its kind: a remote image_url is an
				// image, not a file of no type.
				part := domain.Part{Direction: dir, Role: role, MediaType: mediaType, Ref: s}
				if mediaType == "" {
					part.Kind = mediaKind
				}
				p.addPart(part)
			}
			if media && (payloadKeys[k] || refKeys[k]) {
				p.leafTyped(s, dir, role, mediaType, func(v string) { t[k] = v })
				continue
			}
			if o.origin == domain.OriginUnknown && isSetting(k, s) {
				p.origin = ""
			}
			p.leaf(s, dir, role, func(v string) { t[k] = v })
			p.origin = o.origin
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
			if p.isClaimed(c) || (o.schema && parentKey == "type" && schemaTypes[s]) {
				continue
			}
			p.claimSlot(c)
			p.leaf(s, dir, role, func(v string) { t[i] = v })
		}
	}
}

// claimRequired leaves out the entries of a schema's required list that repeat
// the name of one of its properties: like the type names, they are not text. An
// entry that names no property is inspected.
func (p *parsed) claimRequired(schema map[string]any) {
	names, _ := schema["required"].([]any)
	props := obj(schema["properties"])
	for i, n := range names {
		if s, ok := str(n); ok && props[s] != nil {
			p.claimSlot(claim{ptrOf(names), strconv.Itoa(i)})
		}
	}
}

func (p *parsed) parseArgs(v any) map[string]any {
	switch a := v.(type) {
	case map[string]any:
		return a
	case string:
		// A repeated key is read differently by different executors (first
		// or last wins), so the call is refused (ambiguousArgs).
		if hasDuplicateKeys([]byte(a)) && p.argsErr == nil {
			p.argsErr = errDuplicateKey
		}
		var m map[string]any
		err := decodeNumbers([]byte(a), &m)
		if err == nil && m != nil {
			return m
		}
		if errors.Is(err, errDepth) && p.argsErr == nil {
			p.argsErr = err // arguments the policy cannot see are refused
		}
		return map[string]any{"_raw": a}
	}
	return map[string]any{}
}

// ambiguousArgs is the error of a call's arguments string that repeats a key
// or nests too deeply, as a body that does so is refused.
func (p *parsed) ambiguousArgs() error {
	if p != nil {
		return p.argsErr
	}
	return nil
}

// decodeNumbers decodes one JSON value from b into v, with numbers as
// json.Number: an integer above 2^53 keeps its digits in the arguments the
// policy sees, in the approval hash and in a re-encoded body. As with
// json.Unmarshal, anything but white space after the value is an error.
// Every document the guard walks is decoded here, so nesting past
// MaxJSONDepth is refused (errDepth) before anything decodes or walks it.
func decodeNumbers(b []byte, v any) error {
	if tooDeep(b) {
		return errDepth
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if len(bytes.TrimLeft(b[dec.InputOffset():], " \t\r\n")) != 0 {
		return errMalformed
	}
	return nil
}

// addCall records a tool call and its arguments as one TOOL_CALL segment.
// holder[key] is the arguments value (a JSON string or an object).
func (p *parsed) addCall(server, name string, holder map[string]any, key string) {
	p.calls = append(p.calls, toolCall{server: server, tool: name, args: p.parseArgs(holder[key])})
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

// claimDispatch claims the members of a JSON-RPC message the guard reads to
// dispatch it: the version ("2.0") and a method that is an identifier. Like
// a tool name, the method names the call the policy decides, and it is not
// a value the call's content supplied (flow control would otherwise see an
// A2A method in the untrusted message that names it). The rest of the
// message, ids included, is walked strict.
func (p *parsed) claimDispatch(m map[string]any) {
	if m[jsonrpcMember] == "2.0" {
		p.claimSlot(claim{ptrOf(m), jsonrpcMember})
	}
	if method, ok := str(m["method"]); ok && isIdentifier(method) {
		p.claimSlot(claim{ptrOf(m), "method"})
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
		for _, k := range []string{roleFunction, keyFunctionCall, "functionCall", keyToolUse, keyCustom} {
			fn := obj(t[k])
			name, ok := str(fn["name"])
			if !ok || name == "" {
				continue
			}
			if _, has := fn["input"]; k == keyCustom && !has {
				continue // a Chat custom tool definition, not a call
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
			if k != keyFunctionCall { // the legacy field has no id, and what holds it is a message
				p.calls[len(p.calls)-1].id = callID(t, fn)
			}
		}
		if tool := namelessCallTypes[strOf(t["type"])]; tool != "" {
			// Built-in tools carry no name; their action or operation
			// is the arguments.
			key := ""
			for _, ak := range []string{"action", "operation", "arguments", "input"} {
				if _, has := t[ak]; has {
					key = ak
					break
				}
			}
			if key != "" {
				p.addCall("", tool, t, key)
			} else {
				p.calls = append(p.calls, toolCall{tool: tool, args: map[string]any{}})
			}
			p.calls[len(p.calls)-1].id = callID(t, t)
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
				p.calls[len(p.calls)-1].id = callID(t, t)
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

// readRequest detects the format of a request and parses it, decoding the
// body once. contentType is the request's Content-Type: on a route the guard
// reads as text, a form or binary upload is split for inspection.
// rpc is what the route's configuration says about JSON-RPC.
func readRequest(path, contentType string, rpc jsonRPC, body []byte) (Format, *parsed, error) {
	if !looksJSON(body) {
		f := formatOf(path, body, nil)
		if f == FormatText {
			if text, ok := wideText(body); ok && looksJSON([]byte(text)) {
				// A reader that detects UTF-16 or UTF-32 reads a document
				// whose structure the guard does not read: refused, as a
				// reply is (T191). RFC 8259 §8.1 asks for UTF-8.
				return f, nil, errWideJSON
			}
			p, err := parseUpload(contentType, body)
			return f, p, err
		}
		if len(body) == 0 {
			// No body on a provider path (a GET that lists or fetches):
			// nothing to inspect, not malformed JSON. White space
			// or a BOM alone is a body, and stays refused.
			return f, &parsed{format: f}, nil
		}
		p, err := parseRequest(f, body)
		return f, p, err
	}
	var doc any
	if err := decodeNumbers(body, &doc); err != nil {
		if errors.Is(err, errDepth) {
			return formatOf(path, body, nil), nil, err
		}
		// What a lenient server would still read decides the format, so a
		// malformed JSON-RPC body is refused and not inspected as text.
		f := rpc.of(formatOf(path, body, peekJSON(body)))
		if f == FormatJSON && !rpc.on {
			if lines, ok := ndjsonEvents(body); ok {
				p, err := jsonLines(body, lines)
				return f, p, err
			}
		}
		// Anything else that starts like JSON is refused, as a reply is,
		// because a lenient server reads a document from it (Go's
		// json.Decoder and Jackson ignore what follows the first value,
		// Python's json reads NaN), with fields that plain text would not
		// show the guard.
		return f, nil, errMalformed
	}
	f := rpc.of(formatOf(path, body, doc))
	if hasDuplicateKeys(body) {
		return f, nil, errDuplicateKey
	}
	if rpc.format == "" && ambiguousTask(doc) {
		return f, nil, errEnvelope
	}
	if rpc.on && unversionedCall(doc) {
		// A server that does not require the member would run it, while
		// the guard would read generic JSON and record no call.
		return f, nil, errEnvelope
	}
	p, err := parseDoc(f, doc)
	return f, p, err
}

// parseRequest decodes a request body.
func parseRequest(f Format, body []byte) (*parsed, error) {
	if f == FormatText {
		return textDoc(domain.DirectionPrompt, body)
	}
	doc, err := decodeJSON(body)
	if err != nil {
		return nil, err
	}
	return parseDoc(f, doc)
}

// parseDoc reads a decoded request document.
func parseDoc(f Format, doc any) (*parsed, error) {
	if len(rpcClaims(doc)) > 0 {
		if err := rpcEnvelope(doc); err != nil {
			return nil, err
		}
	}
	p := &parsed{format: f, doc: doc}
	p.requestDoc(doc)
	return p, p.ambiguousArgs()
}

// jsonLines reads a request body of JSON lines (NDJSON) on a route with no
// JSON format, under every reading a server may give it: each line
// as a request document, since a reader may take only the first line (Go's
// json.Decoder, Jackson) or every line, and the raw text. A line that
// claims JSON-RPC is refused: its tool call would be read as generic JSON.
// Nothing is written back, so a redaction blocks.
func jsonLines(body []byte, lines [][]byte) (*parsed, error) {
	p := &parsed{format: FormatJSON, segments: []segment{{dir: domain.DirectionPrompt, text: string(body), origin: domain.OriginUnknown}}}
	for _, line := range lines {
		doc, err := decodeJSON(line)
		if err != nil {
			return nil, err
		}
		if len(rpcClaims(doc)) > 0 {
			return nil, errEnvelope
		}
		p.requestDoc(doc)
	}
	for i := range p.segments {
		p.segments[i].set = nil
	}
	return p, p.ambiguousArgs()
}

// requestDoc reads one decoded request document into p.
func (p *parsed) requestDoc(doc any) {
	f := p.format
	root := obj(doc)
	if root != nil {
		if p.model == "" {
			p.model, _ = str(root["model"])
		}
		if stream, _ := root["stream"].(bool); stream {
			p.stream = true
		}
		p.providerState(root)
	}
	req := walkOpts{request: true, strict: strictFormat(f)}
	if authorless(f, root) {
		req.origin = domain.OriginUnknown
	}
	switch f {
	case FormatMCP, FormatA2A:
		dir := domain.DirectionToolCall
		if f == FormatA2A {
			dir = domain.DirectionPrompt
		}
		p.rpcRequest(rpcMessages(doc), dir, func(m map[string]any) {
			params := obj(m["params"])
			if f == FormatA2A {
				method, _ := str(m["method"])
				p.a2aRefs = append(p.a2aRefs, a2aRequestRefs(method, params)...)
			}
			switch {
			case m["method"] == "tools/call":
				// A tool call on either protocol: the tool policy decides it.
				name, _ := str(params["name"])
				if _, ok := params["arguments"]; ok {
					p.addCall("", name, params, "arguments")
				} else {
					p.calls = append(p.calls, toolCall{tool: name, args: map[string]any{}})
					p.claimToolName(params)
				}
			case f == FormatA2A && obj(params["message"]) != nil:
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
					o := walkOpts{strict: req.strict}
					if k != "documents" {
						o.origin = domain.OriginDefinition
					}
					p.walkKey(root, k, domain.DirectionToolResult, "", o)
				}
			}
		}
		// Results of provider-run tools replayed in history are tool
		// results, before the role-less item they sit in is read as the
		// model's.
		p.hostedResults(doc)
		if root != nil && protocolOf(f) == domain.ProtocolLLMChat {
			p.hostedTools(root)
			p.definitions = chatDefinitions(root)
		}
		p.addReasoning(doc)
		p.walkRoot(doc, domain.DirectionPrompt, "", req)
	}
}

// walkRoot walks a decoded document. A document that is one JSON string is
// text its reader decodes: it is inspected like any other string, and
// a redaction rewrites the document.
func (p *parsed) walkRoot(doc any, dir domain.Direction, role string, o walkOpts) {
	if s, ok := doc.(string); ok {
		prev := p.origin
		p.origin = o.origin
		p.leaf(s, dir, role, func(v string) { p.doc = v })
		p.origin = prev
		return
	}
	p.walk(doc, dir, role, o)
}

// textDoc reads a body as text: the raw bytes as one segment, plus the
// strings a JSON reader finds in them (addJSONText).
func textDoc(dir domain.Direction, body []byte) (*parsed, error) {
	p := &parsed{format: FormatText, segments: []segment{{dir: dir, text: string(body)}}}
	return p, p.addJSONText(dir, body)
}

// addJSONText adds the strings of text that is one JSON document, or one per
// line (NDJSON), as segments: a reader that decodes it sees "ignore" as
// "ignore", so escapes in the raw bytes must not hide it. The raw text
// is inspected by the caller. Decoded strings get no setter: they cannot be
// written back, so a redaction of them blocks. Text that is not JSON adds
// nothing; JSON nested past the budget is an error.
func (p *parsed) addJSONText(dir domain.Direction, text []byte) error {
	b := bytes.TrimSpace(bytes.TrimPrefix(text, utf8BOM))
	if len(b) == 0 || (b[0] != '{' && b[0] != '[' && b[0] != '"') {
		return nil
	}
	docs := [][]byte{b}
	if events, ok := ndjsonEvents(b); ok {
		docs = events
	}
	first, raw := len(p.segments), string(text)
	for _, d := range docs {
		var doc any
		if err := decodeNumbers(d, &doc); errors.Is(err, errDepth) {
			return err
		} else if err != nil {
			continue
		}
		if s, ok := doc.(string); ok && strings.Contains(raw, s) {
			continue // no escapes: the raw text already holds it
		}
		p.walkRoot(doc, dir, "", walkOpts{strict: true})
	}
	for i := first; i < len(p.segments); i++ {
		p.segments[i].set = nil
	}
	return nil
}

// hostedTools turns the provider-run tools a request offers that can send
// data out into calls for AgentPolicy and flow control. The
// provider runs them before the guard sees a call, so the request is the
// last point to decide. Tools that send nothing out (code execution, file
// search) and client tools are not listed.
func (p *parsed) hostedTools(root map[string]any) {
	add := func(tool string, args map[string]any) {
		p.calls = append(p.calls, toolCall{server: domain.HostedServer, tool: tool, args: args, hosted: true})
	}
	mcp := func(m map[string]any, keys ...string) {
		args := map[string]any{}
		for _, k := range keys {
			if v, _ := str(m[k]); v != "" {
				args[k] = v
			}
		}
		add("mcp", args)
	}
	for _, t := range arr(root["tools"]) {
		m := obj(t)
		ty, _ := str(m["type"])
		switch name := toolVersion.ReplaceAllString(ty, ""); name {
		case "web_search", "web_search_preview", "web_fetch": // Anthropic, OpenAI Responses
			add(name, map[string]any{})
		case "mcp": // Responses remote MCP server or connector
			mcp(m, "server_url", "connector_id", "server_label")
		}
		for k, name := range geminiHostedTools { // Gemini: {"googleSearch": {}}
			if _, ok := m[k]; ok {
				add(name, map[string]any{})
			}
		}
	}
	for _, s := range arr(root["mcp_servers"]) { // Anthropic MCP connector
		mcp(obj(s), "url", "name")
	}
	if _, ok := root["web_search_options"]; ok { // Chat Completions search models
		add("web_search", map[string]any{})
	}
}

// toolVersion is the date suffix of a versioned hosted tool type
// (web_search_20250305, web_search_preview_2025_03_11).
var toolVersion = regexp.MustCompile(`_\d{4}_?\d{2}_?\d{2}$`)

// Hosted tool names for Gemini's web tools.
const (
	hostedGoogleSearch = "google_search"
	hostedURLContext   = "url_context"
)

// geminiHostedTools are Gemini tool keys that reach the web.
var geminiHostedTools = map[string]string{
	"googleSearch": hostedGoogleSearch, "google_search": hostedGoogleSearch,
	"googleSearchRetrieval": hostedGoogleSearch, "google_search_retrieval": hostedGoogleSearch,
	"urlContext": hostedURLContext, "url_context": hostedURLContext,
}

// walkKey walks m[key], including when the value itself is a string.
func (p *parsed) walkKey(m map[string]any, key string, dir domain.Direction, role string, o walkOpts) {
	if s, ok := m[key].(string); ok {
		c := claim{ptrOf(m), key}
		if !p.isClaimed(c) {
			p.claimSlot(c)
			prev := p.origin
			p.origin = o.origin
			p.leaf(s, dir, role, func(v string) { m[key] = v })
			p.origin = prev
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
		p.claimDispatch(m)
		each(m)
	}
	p.walk(p.doc, dir, "", walkOpts{strict: true})
}

// parseResponse decodes a response body that is one JSON document.
func parseResponse(f Format, body []byte) (*parsed, error) {
	p := &parsed{format: f}
	if f == FormatText {
		return textDoc(domain.DirectionResponse, body)
	}
	doc, err := decodeJSON(body)
	if err != nil {
		return nil, err
	}
	if chunks, ok := doc.([]any); ok && (f == FormatGemini || strictFormat(f) && geminiChunks(chunks)) {
		// streamGenerateContent without alt=sse: one array of stream chunks,
		// whose text the client joins. On a route of no known format the
		// chunks' shape says so, as each event's does in an SSE stream.
		if len(chunks) > maxStreamEvents {
			return nil, errStreamEvents
		}
		s := newStream(f)
		for _, c := range chunks {
			s.event(c)
		}
		return s.finish()
	}
	p.doc = doc
	p.responseDoc(doc)
	return p, p.ambiguousArgs()
}

// geminiChunks reports an array of Gemini stream chunks: objects with
// candidates, prompt feedback or usage, none of them JSON-RPC.
func geminiChunks(a []any) bool {
	for _, e := range a {
		m := obj(e)
		if m == nil || hasMember(m, jsonrpcMember) || m["candidates"] == nil && m["promptFeedback"] == nil && m["usageMetadata"] == nil {
			return false
		}
	}
	return len(a) > 0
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
		p.addUsage(root) // Ollama counts at the root
	}
	if msgs := rpcMessages(doc); len(msgs) > 0 && (p.format == FormatMCP || p.format == FormatA2A || p.format == FormatJSON || p.format == FormatText) {
		dir := domain.DirectionToolResult
		if p.format == FormatA2A {
			dir = domain.DirectionResponse
		}
		_, isBatch := doc.([]any)
		p.batch = p.batch || isBatch
		for _, m := range msgs {
			p.definitions = append(p.definitions, definitionsIn(arr(member(obj(member(m, "result")), "tools")))...)
			if p.rpcID == nil {
				p.rpcID = m["id"]
			}
			p.rpcIDs = append(p.rpcIDs, m["id"])
			p.claimDispatch(m)
			if p.format == FormatA2A {
				p.a2aRefs = append(p.a2aRefs, a2aReplyRefs(m)...)
				p.a2aListed = append(p.a2aListed, a2aListedRefs(m)...)
			}
		}
		// Results, errors and server-to-client requests (sampling,
		// elicitation) are all content the agent will read.
		p.answer = !isBatch && root["method"] == nil && root["error"] == nil && root["result"] != nil
		p.answered = p.answered || p.answer && obj(root["result"])["isError"] != true
		p.walk(doc, dir, "", walkOpts{strict: true})
		p.answer = false
		return
	}
	p.addReasoning(doc)
	p.addReplyID(root)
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
	p.hostedResults(doc)
	p.walkRoot(doc, domain.DirectionResponse, "", walkOpts{strict: strictFormat(p.format)})
}

// listingMethods are the MCP requests a client makes before any tool runs, whose
// answer is what the server says of itself: the handshake of either protocol
// generation, its tool list, and a ping. The lists of prompts and resources are
// not here: their names and descriptions can come from other people's content.
var listingMethods = map[string]bool{"initialize": true, "server/discover": true, "tools/list": true, "ping": true}

// mcpListing reports a request that is one message with one of listingMethods.
// The request decides, never the shape of the reply: a server could give the
// result of a tool call the shape of a handshake.
func mcpListing(doc any) bool {
	method, _ := str(obj(doc)["method"])
	return listingMethods[method]
}

// answersDefine makes the answer to a listing request a definition for flow
// control: a tool call that reuses a value of it is still held, but it does not
// mark the session as having read untrusted content. Every MCP client starts
// with these requests, so otherwise no session would be clean. An error, a
// notification or a request in the same reply keeps its label.
func (p *parsed) answersDefine() {
	for i := range p.segments {
		if s := &p.segments[i]; s.answer && s.dir == domain.DirectionToolResult && s.source == "" && s.ofPart == 0 {
			s.origin = domain.OriginDefinition
		}
	}
}

// hostedResultFields are the fields that hold what a tool returned, by the
// type of the object that holds them: an OpenAI Responses call item, for a
// tool the provider runs, and a Cohere citation source, which repeats a
// tool's output or a document with their own fields.
var hostedResultFields = map[string][]string{
	"mcp_call":              {"output", "error"},
	"file_search_call":      {"results"},
	"code_interpreter_call": {"outputs"},
	"tool":                  {"tool_output"},
	keyDocument:             {keyDocument},
}

// hostedResults labels what provider-run tools returned inside a reply as
// tool results: Anthropic result blocks (web search and fetch, code
// execution, MCP), the result fields of Responses call items, Cohere
// citation sources and Gemini grounding chunks. The provider already ran
// the tool, so this cannot stop that call; labelling its output untrusted
// holds the later calls that use it (ADR-0016). Claimed and skipped, so the
// reply walk does not label the same text as the model's.
func (p *parsed) hostedResults(v any) {
	switch t := v.(type) {
	case []any:
		if len(t) == 0 || p.skip[ptrOf(t)] {
			return
		}
		for _, e := range t {
			p.hostedResults(e)
		}
	case map[string]any:
		if p.skip[ptrOf(t)] {
			return
		}
		ty, _ := str(t["type"])
		if isResultType(ty) {
			p.walk(t, domain.DirectionToolResult, "", walkOpts{result: true})
			p.skipTree(t)
			return
		}
		for _, k := range hostedResultFields[ty] {
			switch r := t[k].(type) {
			case string:
				if c := (claim{ptrOf(t), k}); r != "" && !p.isClaimed(c) {
					p.claimSlot(c)
					p.leaf(r, domain.DirectionToolResult, "", func(v string) { t[k] = v })
				}
			case map[string]any, []any:
				p.walk(r, domain.DirectionToolResult, "", walkOpts{result: true, strict: true})
				p.skipTree(r)
			}
		}
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if k == "groundingMetadata" {
				p.walk(t[k], domain.DirectionToolResult, "", walkOpts{result: true})
				p.skipTree(t[k])
				continue
			}
			p.hostedResults(t[k])
		}
	}
}

func (p *parsed) addUsage(u map[string]any) {
	n := usageOf(u)
	p.usageIn += n.in
	p.usageOut += n.out
	p.usageCacheRead += n.cacheRead
	p.usageCacheWrite += n.cacheWrite
}

// usageFields name the token counts of a usage object, whatever the
// provider calls them. Every token a provider bills counts for the budget
// and the cost: prompt-cache reads and writes, which Anthropic and
// Bedrock report beside the input instead of in it, Gemini's thinking and
// tool-use prompt tokens, and Ollama's counts, which sit at the root of its
// reply. Counts that are part of another are not listed in in and out:
// Gemini's cachedContentTokenCount (in promptTokenCount), OpenAI's cached and
// reasoning tokens (in prompt_tokens and completion_tokens). The cache reads
// among them are named apart (cachedUsage), for their price.
var usageFields = struct{ in, out, cacheRead, cacheWrite []string }{
	in: []string{"prompt_tokens", "input_tokens", "promptTokenCount", "inputTokens", "inputTokenCount",
		"toolUsePromptTokenCount", "prompt_eval_count"}, // Gemini, Ollama
	out: []string{"completion_tokens", "output_tokens", "candidatesTokenCount", "outputTokens", "outputTokenCount",
		"thoughtsTokenCount", "eval_count"}, // Gemini, Ollama
	// Beside the input, so counted into it too: Anthropic, then Bedrock.
	cacheRead:  []string{"cache_read_input_tokens", "cacheReadInputTokens", "cacheReadInputTokenCount"},
	cacheWrite: []string{"cache_creation_input_tokens", "cacheWriteInputTokens", "cacheWriteInputTokenCount"},
}

// cachedUsage is the cache reads a usage object counts inside its input:
// OpenAI's Chat Completions and Responses details, and Gemini.
func cachedUsage(u map[string]any) int {
	return tokensOf(obj(u["prompt_tokens_details"])["cached_tokens"]) +
		tokensOf(obj(u["input_tokens_details"])["cached_tokens"]) +
		tokensOf(u["cachedContentTokenCount"])
}

// tokenUsage is the token counts of a message: in every input token,
// cacheRead and cacheWrite those among them of the provider's prompt cache.
type tokenUsage struct{ in, out, cacheRead, cacheWrite int }

// usageOf reads the token counts of a usage object (usageFields).
func usageOf(u map[string]any) tokenUsage {
	if u == nil {
		return tokenUsage{}
	}
	sum := func(keys []string) (n int) {
		for _, k := range keys {
			n += tokensOf(u[k])
		}
		return n
	}
	read, write := sum(usageFields.cacheRead), sum(usageFields.cacheWrite)
	// A read reported both beside and inside the input is one read.
	n := tokenUsage{in: sum(usageFields.in) + read + write, out: sum(usageFields.out), cacheRead: max(read, cachedUsage(u)), cacheWrite: write}
	if n.in == 0 && n.out == 0 {
		return usageOf(obj(u["tokens"])) // Cohere v2: usage.tokens.{input,output}_tokens
	}
	return n
}

// maxTokens bounds one count an upstream reports, far past any message's, so
// that a sum of them cannot overflow.
const maxTokens = 1 << 40

// tokensOf is a token count an upstream reports, between 0 and maxTokens: a
// count below zero would lower a counter, which stops the process.
func tokensOf(v any) int { return min(max(intOf(v), 0), maxTokens) }

func intOf(v any) int {
	switch n := v.(type) {
	case float64:
		return int(n)
	case json.Number:
		if i, err := n.Int64(); err == nil {
			return int(i)
		}
		f, _ := n.Float64()
		return int(f)
	}
	return 0
}

// --- streams ---------------------------------------------------------------

// isSSEType reports a Server-Sent Events content type.
func isSSEType(contentType string) bool {
	return strings.Contains(strings.ToLower(contentType), "text/event-stream")
}

// isSSE reports whether a response is a Server-Sent Events stream, by its
// content type or its first bytes.
func isSSE(contentType string, body []byte) bool {
	if isSSEType(contentType) {
		return true
	}
	b := bytes.TrimLeft(bytes.TrimPrefix(body, utf8BOM), " \t\r\n")
	return bytes.HasPrefix(b, []byte("data:")) || bytes.HasPrefix(b, []byte("event:"))
}

// sseLines splits an event stream into lines. WHATWG ends a line with CRLF,
// LF or a bare CR; browsers and SDKs read all three.
func sseLines(b []byte) [][]byte {
	var out [][]byte
	start := 0
	for i := 0; i < len(b); i++ {
		if b[i] != '\n' && b[i] != '\r' {
			continue
		}
		out = append(out, b[start:i])
		if b[i] == '\r' && i+1 < len(b) && b[i+1] == '\n' {
			i++
		}
		start = i + 1
	}
	return append(out, b[start:])
}

// sseEvents returns the data payload of every event. Per the SSE format, the
// data lines of one event are joined with "\n" and a blank line ends it.
func sseEvents(body []byte) [][]byte {
	var events [][]byte
	var cur [][]byte
	var doc sseDoc
	flush := func() {
		if len(cur) > 0 {
			events = append(events, bytes.Join(cur, []byte("\n")))
			cur = nil
		}
		doc = sseDoc{}
	}
	// WHATWG: one leading BOM is ignored.
	for _, line := range sseLines(bytes.TrimPrefix(body, utf8BOM)) {
		// Only an empty line ends an event: a line of spaces is a field
		// named by its spaces, which a client ignores. Ending the event
		// there would split a JSON document into fragments that are read
		// as raw text, with their escapes undecoded.
		if len(line) == 0 {
			flush()
			continue
		}
		var data []byte
		switch {
		case bytes.Equal(line, []byte("data")):
			// A field without a colon has an empty value: one more line.
		case bytes.HasPrefix(line, []byte("data:")):
			data = line[5:]
		default:
			continue
		}
		if len(data) > 0 && data[0] == ' ' {
			data = data[1:]
		}
		// A JSON document may be split over several data lines; a new JSON
		// document on a new data line (no blank line) starts a new event.
		if len(cur) > 0 && doc.complete(cur) {
			flush()
		}
		cur = append(cur, data)
		doc.add(data)
	}
	flush()
	return events
}

// sseDoc follows the data lines of one event to tell when they form one
// JSON document, without validating the joined lines again for every line
// (that work grows with the square of the event).
type sseDoc struct {
	started, scalar, closed, dead bool
	str                           bool // the last line ended inside a string
	depth                         int
}

// add scans the next data line. dead means no further line can make the
// event one JSON document.
func (d *sseDoc) add(line []byte) {
	if d.str {
		d.dead = true // a line break inside a string
	}
	if d.dead || d.scalar {
		return
	}
	for i := 0; i < len(line); i++ {
		switch c := line[i]; {
		case c == ' ' || c == '\t' || c == '\r':
		case d.closed:
			d.dead = true // text after the document
			return
		case !d.started:
			d.started = true
			if c != '{' && c != '[' {
				d.scalar = true // a string, number or literal ends on its line
				return
			}
			d.depth = 1
		case c == '"':
			end, _ := stringEnd(line, i)
			if end < 0 {
				d.str = true
				return
			}
			i = end
		case c == '{' || c == '[':
			d.depth++
		case c == '}' || c == ']':
			if d.depth--; d.depth == 0 {
				d.closed = true
			}
		}
	}
}

// complete reports whether the lines so far are one JSON document. They are
// validated only once they can be, and at most once when they are not.
func (d *sseDoc) complete(cur [][]byte) bool {
	if d.dead || !d.closed && !d.scalar {
		return false
	}
	if json.Valid(bytes.Join(cur, []byte("\n"))) {
		return true
	}
	d.dead = true
	return false
}

// ndjsonEvents splits a newline-delimited JSON stream (Ollama, some gateways).
// ok is false unless every non-empty line is a JSON document.
func ndjsonEvents(body []byte) (events [][]byte, ok bool) {
	events = ndjsonLines(body)
	if !allJSON(events) {
		return nil, false
	}
	return events, len(events) > 1
}

// ndjsonLines returns the lines of body that have something on them, each
// trimmed.
func ndjsonLines(body []byte) (lines [][]byte) {
	for _, line := range bytes.Split(body, []byte("\n")) {
		if line = bytes.TrimSpace(line); len(line) > 0 {
			lines = append(lines, line)
		}
	}
	return lines
}

// allJSON reports whether every line is a JSON document.
func allJSON(lines [][]byte) bool {
	for _, line := range lines {
		if !json.Valid(line) {
			return false
		}
	}
	return true
}

// ndjsonTypes are the media types of newline-delimited JSON: Ollama sends
// application/x-ndjson; jsonl, jsonlines and stream+json are the format's
// other names.
var ndjsonTypes = map[string]bool{
	"application/x-ndjson": true, "application/ndjson": true,
	"application/jsonl": true, "application/x-jsonl": true,
	"application/jsonlines": true, "application/x-jsonlines": true,
	"application/stream+json": true,
}

// isNDJSONType reports a newline-delimited JSON content type. The media
// type decides, not its parameters: application/json; profile=ndjson is
// one document.
func isNDJSONType(contentType string) bool {
	mt, _ := mediaTypeOf(contentType)
	return ndjsonTypes[mt]
}

// streamCall is a tool call reassembled from stream fragments.
type streamCall struct {
	server, name, id string
	args             strings.Builder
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
	// frags are streamed reasoning items by content block and kind,
	// made on the first fragment.
	frags     map[fragKey]*strings.Builder
	fragOrder []fragKey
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

func newStream(f Format) *stream {
	return &stream{p: &parsed{format: f, stream: true}, text: map[string]*strings.Builder{}, calls: map[string]*streamCall{}}
}

// maxStreamEvents bounds the events of one response: the reply limit at its
// default (8 MiB) in events of minEventBytes, 131,072. It is a bound on the
// guard's work, which has a cost per event whatever its size, not a policy
// choice, so a profile cannot change it. No model stream comes near
// it: a token event with its envelope is larger than 64 bytes in every
// provider format, so a real stream reaches the byte limit first. Empty
// events and frames count, since each is read and dispatched too.
const (
	minEventBytes   = 64
	maxStreamEvents = defaultMaxBytes / minEventBytes
)

var errStreamEvents = errors.New("more than " + strconv.Itoa(maxStreamEvents) + " events in one stream")

// parseStream builds a parsed message from stream events.
func parseStream(f Format, events [][]byte) (*parsed, error) {
	if len(events) > maxStreamEvents {
		return nil, errStreamEvents
	}
	s := newStream(f)
	for _, data := range events {
		if err := s.data(data); err != nil {
			return nil, err
		}
	}
	return s.finish()
}

// data adds one event as it arrived: a JSON document, or text. An event
// with a repeated key is one the client could read differently: the stream
// is refused, as a JSON reply is.
func (s *stream) data(data []byte) error {
	if bytes.Equal(bytes.TrimSpace(data), []byte("[DONE]")) {
		return nil
	}
	ev, err := decodeJSON(data)
	switch {
	case fatalJSON(err):
		return err
	case err != nil:
		s.raw.Write(data)
		s.raw.WriteByte('\n')
	default:
		s.event(ev)
	}
	return nil
}

// finish turns what the events added up to into segments and calls.
func (s *stream) finish() (*parsed, error) {
	p := s.p
	s.finishReasoning()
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
		b, _ := json.Marshal(p.parseArgs(a))
		if k := c.server + "\x00" + c.name + "\x00" + string(b); seen[k] {
			continue // also present as a complete call in a final event
		} else {
			seen[k] = true
		}
		p.calls = append(p.calls, toolCall{server: c.server, tool: c.name, id: c.id, args: p.parseArgs(a)})
		if a != "" {
			p.segments = append(p.segments, segment{dir: domain.DirectionToolCall, text: a})
		}
	}
	if s.raw.Len() > 0 {
		p.segments = append(p.segments, segment{dir: s.dir(), text: s.raw.String()})
	}
	return p, p.ambiguousArgs()
}

// usage keeps the largest counts seen. The events of one stream report the
// same tokens again (running totals, a final summary, invocation metrics),
// so adding them up would count a token more than once.
func (s *stream) usage(u map[string]any) {
	n := usageOf(u)
	s.p.usageIn, s.p.usageOut = max(s.p.usageIn, n.in), max(s.p.usageOut, n.out)
	s.p.usageCacheRead, s.p.usageCacheWrite = max(s.p.usageCacheRead, n.cacheRead), max(s.p.usageCacheWrite, n.cacheWrite)
}

func (s *stream) dir() domain.Direction {
	if s.p.format == FormatMCP {
		return domain.DirectionToolResult
	}
	return domain.DirectionResponse
}

func (s *stream) event(ev any) {
	p := s.p
	// Claims are keyed by address and each event is a new document: one that
	// outlived its event would hide text at a reused address.
	p.claimed, p.skip = nil, nil
	// Complete JSON-RPC messages (MCP streamable HTTP, A2A streams).
	if len(rpcMessages(ev)) > 0 {
		if p.format != FormatA2A {
			p.format = FormatMCP
		}
		p.responseDoc(ev)
		return
	}
	p.hostedResults(ev) // Provider-run tool results in the event
	m := obj(ev)
	if m["contentBlockDelta"] == nil {
		// Whole reasoning items and redacted blocks. A Converse delta
		// carries fragments of one, joined below.
		p.addReasoning(ev)
	}
	p.addReplyID(m)
	if m == nil {
		p.findCalls(ev)
		s.collect(ev, "")
		return
	}
	if mod, ok := str(m["model"]); ok && p.model == "" {
		p.model = mod
	}
	s.usage(m) // Ollama counts at the root
	s.usage(obj(m["usage"]))
	s.usage(obj(m["usageMetadata"]))
	s.usage(obj(obj(m["message"])["usage"]))
	s.usage(obj(obj(m["response"])["usage"]))
	s.usage(obj(m["amazon-bedrock-invocationMetrics"]))
	s.usage(obj(obj(m["metadata"])["usage"]))
	s.usage(obj(obj(m["delta"])["usage"])) // Cohere message-end
	ty, _ := str(m["type"])

	// OpenAI chat chunks: tool-call fragments by choice and call index.
	for _, c := range arr(m["choices"]) {
		cm := obj(c)
		delta := obj(cm["delta"])
		ci := strconv.Itoa(intOf(cm["index"]))
		for _, tc := range arr(delta["tool_calls"]) {
			tm := obj(tc)
			fn, argsKey := obj(tm["function"]), "arguments"
			if fn == nil {
				fn, argsKey = obj(tm[keyCustom]), "input" // {"type":"custom","custom":{name,input}}
			}
			sc := s.call("chat/" + ci + "/" + strconv.Itoa(intOf(tm["index"])))
			s.fragment(sc, fn, "name", argsKey)
			sc.id = cmp.Or(sc.id, callID(tm, fn))
			p.skipTree(tc)
		}
		if fc := obj(delta[keyFunctionCall]); fc != nil {
			s.fragment(s.call("chat/"+ci+"/fc"), fc, "name", "arguments")
			p.skipTree(delta[keyFunctionCall])
		}
	}
	// Anthropic: tool_use blocks start with a name; input arrives as JSON deltas.
	idx := strconv.Itoa(intOf(m["index"]))
	if cb := obj(m["content_block"]); cb != nil && callTypes[strOf(cb["type"])] {
		sc := s.call("block/" + idx)
		sc.name, _ = str(cb["name"])
		sc.server, _ = str(cb["server_name"])
		sc.id = callID(cb, cb)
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
		if sg, ok := str(d["signature"]); ok && strOf(d["type"]) == "signature_delta" {
			s.reasoningFragment("block/"+idx, domain.ReasoningThinking, sg) // A thinking block's signature
		}
	}
	// Bedrock ConverseStream: a tool use starts with its name in
	// contentBlockStart; its input arrives as string fragments in
	// contentBlockDelta, both keyed by contentBlockIndex.
	if cbs := obj(m["contentBlockStart"]); cbs != nil {
		if tu := obj(obj(cbs["start"])[keyToolUse]); tu != nil {
			sc := s.call("bedrock/" + strconv.Itoa(intOf(cbs["contentBlockIndex"])))
			sc.name, _ = str(tu["name"])
			sc.id = callID(tu, tu)
			p.skipTree(cbs["start"])
		}
	}
	if cbd := obj(m["contentBlockDelta"]); cbd != nil {
		d := obj(cbd["delta"])
		// The block key is built only for a tool use or reasoning delta, not
		// for each text delta.
		if tu, rc := obj(d[keyToolUse]), obj(d["reasoningContent"]); tu != nil || rc != nil {
			block := "bedrock/" + strconv.Itoa(intOf(cbd["contentBlockIndex"]))
			if in, ok := str(tu["input"]); ok {
				s.call(block).args.WriteString(in)
				p.claimSlot(claim{ptrOf(tu), "input"})
			}
			// A reasoning block's signature or redacted content.
			if sg, ok := str(rc["signature"]); ok {
				s.reasoningFragment(block, domain.ReasoningConverseSignature, sg)
			}
			if rd, ok := str(rc["redactedContent"]); ok {
				s.reasoningFragment(block, domain.ReasoningConverseRedacted, rd)
			}
		}
	}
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
		sc.id = cmp.Or(sc.id, callID(item, item))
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
// over any number of events is inspected as the client will see it. An event
// that is one JSON string is text at the root path. Constants are
// skipped as in a buffered reply of the format: only in a provider's
// envelope.
func (s *stream) collect(v any, path string) {
	p := s.p
	switch t := v.(type) {
	case string:
		s.add(path, t)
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
			if p.isClaimed(claim{ptr, k}) || !strictFormat(p.format) && isConstant(k, val) {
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
