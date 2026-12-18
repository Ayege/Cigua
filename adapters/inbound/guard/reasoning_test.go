package guard

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ayege/cigua/adapters/outbound/flowstore"
	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
	"github.com/ayege/cigua/core/ports/fakes"
)

// Encrypted reasoning items as the providers document them (read
// 2026-12-07): an OpenAI Responses item {"type":"reasoning", ...,
// "encrypted_content"} (developers.openai.com/api/docs/guides/reasoning),
// an Anthropic {"type":"thinking","thinking","signature"} block, a
// {"type":"redacted_thinking","data"} block, and in an Anthropic stream a
// signature_delta just before content_block_stop
// (platform.claude.com/docs/en/build-with-claude/thinking). Read
// 2026-12-10: a Gemini Part's "thoughtSignature" (aistudio.google.com
// api-reference, Part), and a Bedrock Converse ReasoningContentBlock
// (reasoningText {text, signature} or redactedContent), streamed as a
// ReasoningContentBlockDelta of text, signature or redactedContent
// (docs.aws.amazon.com/bedrock/latest/APIReference).
const (
	encA = "gAAAAABpZW5jcnlwdGVkLXJlYXNvbmluZy1h"
	encB = "gAAAAABpZW5jcnlwdGVkLXJlYXNvbmluZy1i"
	sigA = "EqQBCgIYAhIM1gbcDa9GJwZA2bAAAA"
	redA = "EmwKAhgBEgy3va3pzix/LafPsn4aAAAA"
	gsA  = "CiQBcsjafGVtaW5pLXRob3VnaHQtc2lnbmF0dXJlLWE="
	gsB  = "CiQBcsjafGVtaW5pLXRob3VnaHQtc2lnbmF0dXJlLWI="
)

func itemsOf(t *testing.T, p *parsed) []domain.ReasoningItem {
	t.Helper()
	if p == nil {
		t.Fatal("no parse")
	}
	return p.reasoning
}

// TestReasoningItemsParsed (B208, B243): the encrypted reasoning items of
// requests, replies and streams, once each, with their kind. Expected
// values are hand-built.
func TestReasoningItemsParsed(t *testing.T) {
	oa := func(v string) domain.ReasoningItem {
		return domain.ReasoningItem{Kind: domain.ReasoningOpenAI, Value: v}
	}
	th := func(v string) domain.ReasoningItem {
		return domain.ReasoningItem{Kind: domain.ReasoningThinking, Value: v}
	}
	rd := func(v string) domain.ReasoningItem {
		return domain.ReasoningItem{Kind: domain.ReasoningRedacted, Value: v}
	}
	gm := func(v string) domain.ReasoningItem {
		return domain.ReasoningItem{Kind: domain.ReasoningGemini, Value: v}
	}
	cs := func(v string) domain.ReasoningItem {
		return domain.ReasoningItem{Kind: domain.ReasoningConverseSignature, Value: v}
	}
	cr := func(v string) domain.ReasoningItem {
		return domain.ReasoningItem{Kind: domain.ReasoningConverseRedacted, Value: v}
	}
	requests := []struct {
		name, path, body string
		want             []domain.ReasoningItem
	}{
		{"Responses input", "/v1/responses", `{"model":"gpt-5","store":false,"input":[` +
			`{"role":"user","content":"hi"},` +
			`{"type":"reasoning","id":"rs_1","summary":[],"encrypted_content":"` + encA + `"},` +
			`{"type":"function_call","call_id":"c1","name":"f","arguments":"{}"},` +
			`{"type":"function_call_output","call_id":"c1","output":"ok"}]}`, []domain.ReasoningItem{oa(encA)}},
		{"Responses item without encrypted content", "/v1/responses", `{"model":"gpt-5","input":[{"type":"reasoning","id":"rs_1","summary":[]}]}`, nil},
		{"Anthropic history", "/v1/messages", `{"model":"claude-x","max_tokens":10,"messages":[` +
			`{"role":"user","content":"hi"},` +
			`{"role":"assistant","content":[{"type":"thinking","thinking":"","signature":"` + sigA + `"},{"type":"redacted_thinking","data":"` + redA + `"},` +
			`{"type":"tool_use","id":"t1","name":"f","input":{}}]},` +
			`{"role":"user","content":[{"type":"tool_result","tool_use_id":"t1","content":"ok"}]}]}`, []domain.ReasoningItem{th(sigA), rd(redA)}},
		{"the same item twice", "/v1/responses", `{"model":"gpt-5","input":[` +
			`{"type":"reasoning","id":"rs_1","summary":[],"encrypted_content":"` + encA + `"},` +
			`{"type":"reasoning","id":"rs_1","summary":[],"encrypted_content":"` + encA + `"}]}`, []domain.ReasoningItem{oa(encA)}},
		{"Gemini history", "/v1beta/models/gemini-3-pro:generateContent", `{"contents":[` +
			`{"role":"user","parts":[{"text":"hi"}]},` +
			`{"role":"model","parts":[{"functionCall":{"name":"f","args":{}},"thoughtSignature":"` + gsA + `"}]},` +
			`{"role":"user","parts":[{"functionResponse":{"name":"f","response":{"ok":true}}}]},` +
			// The proto field name is accepted in a request too.
			`{"role":"model","parts":[{"text":"done","thought_signature":"` + gsB + `"}]}]}`, []domain.ReasoningItem{gm(gsA), gm(gsB)}},
		{"Converse history", "/model/anthropic.claude-x/converse", `{"messages":[` +
			`{"role":"user","content":[{"text":"hi"}]},` +
			`{"role":"assistant","content":[{"reasoningContent":{"reasoningText":{"text":"Let me check.","signature":"` + sigA + `"}}},` +
			`{"reasoningContent":{"redactedContent":"` + redA + `"}},{"toolUse":{"toolUseId":"t1","name":"f","input":{}}}]},` +
			`{"role":"user","content":[{"toolResult":{"toolUseId":"t1","content":[{"text":"ok"}]}}]}]}`, []domain.ReasoningItem{cs(sigA), cr(redA)}},
		{"an item's text inside a string is not an item", "/v1/chat/completions", `{"model":"m","messages":[{"role":"user","content":"{\"type\":\"reasoning\",\"encrypted_content\":\"` + encA + `\"}"}]}`, nil},
	}
	for _, tt := range requests {
		_, p, err := readRequest(tt.path, "application/json", jsonRPC{}, []byte(tt.body))
		if err != nil {
			t.Fatalf("%s: %v", tt.name, err)
		}
		if got := itemsOf(t, p); !slices.Equal(got, tt.want) {
			t.Errorf("%s: %v, want %v", tt.name, got, tt.want)
		}
	}

	replies := []struct {
		name, path, contentType string
		format                  Format
		body                    string
		want                    []domain.ReasoningItem
	}{
		{"Responses reply", "/v1/responses", "application/json", FormatResponses, `{"id":"resp_1","model":"gpt-5-2026-08-07","output":[` +
			`{"type":"reasoning","id":"rs_1","summary":[],"encrypted_content":"` + encA + `"},` +
			`{"type":"message","role":"assistant","content":[{"type":"output_text","text":"hello"}]}]}`, []domain.ReasoningItem{oa(encA)}},
		{"Responses stream", "/v1/responses", "text/event-stream", FormatResponses,
			"event: response.output_item.added\ndata: {\"type\":\"response.output_item.added\",\"output_index\":0,\"item\":{\"type\":\"reasoning\",\"id\":\"rs_1\",\"summary\":[]}}\n\n" +
				"event: response.output_item.done\ndata: {\"type\":\"response.output_item.done\",\"output_index\":0,\"item\":{\"type\":\"reasoning\",\"id\":\"rs_1\",\"summary\":[],\"encrypted_content\":\"" + encA + "\"}}\n\n" +
				"event: response.output_text.delta\ndata: {\"type\":\"response.output_text.delta\",\"output_index\":1,\"delta\":\"hello\"}\n\n" +
				"event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_1\",\"output\":[{\"type\":\"reasoning\",\"id\":\"rs_1\",\"summary\":[],\"encrypted_content\":\"" + encA + "\"},{\"type\":\"reasoning\",\"id\":\"rs_2\",\"summary\":[],\"encrypted_content\":\"" + encB + "\"}]}}\n\n",
			[]domain.ReasoningItem{oa(encA), oa(encB)}},
		{"Anthropic reply", "/v1/messages", "application/json", FormatAnthropic, `{"id":"msg_1","type":"message","role":"assistant","model":"claude-x","content":[` +
			`{"type":"thinking","thinking":"Let me check.","signature":"` + sigA + `"},{"type":"redacted_thinking","data":"` + redA + `"},` +
			`{"type":"text","text":"done"}]}`, []domain.ReasoningItem{th(sigA), rd(redA)}},
		{"Anthropic stream", "/v1/messages", "text/event-stream", FormatAnthropic,
			"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"thinking\",\"thinking\":\"\",\"signature\":\"\"}}\n\n" +
				"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"thinking_delta\",\"thinking\":\"Let me check.\"}}\n\n" +
				"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"signature_delta\",\"signature\":\"" + sigA[:10] + "\"}}\n\n" +
				"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"signature_delta\",\"signature\":\"" + sigA[10:] + "\"}}\n\n" +
				"event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n" +
				"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":1,\"content_block\":{\"type\":\"redacted_thinking\",\"data\":\"" + redA + "\"}}\n\n" +
				"event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":1}\n\n",
			[]domain.ReasoningItem{rd(redA), th(sigA)}},
		{"Gemini reply", "/v1beta/models/gemini-3-pro:generateContent", "application/json", FormatGemini, `{"candidates":[{"content":{"role":"model","parts":[` +
			`{"text":"I looked it up.","thought":true},{"text":"done","thoughtSignature":"` + gsA + `"}]}}],"modelVersion":"gemini-3-pro"}`,
			[]domain.ReasoningItem{gm(gsA)}},
		{"Gemini stream", "/v1beta/models/gemini-3-pro:streamGenerateContent", "text/event-stream", FormatGemini,
			"data: {\"candidates\":[{\"content\":{\"role\":\"model\",\"parts\":[{\"text\":\"do\"}]}}]}\n\n" +
				"data: {\"candidates\":[{\"content\":{\"role\":\"model\",\"parts\":[{\"text\":\"ne\"}]}}]}\n\n" +
				"data: {\"candidates\":[{\"content\":{\"role\":\"model\",\"parts\":[{\"text\":\"\",\"thoughtSignature\":\"" + gsA + "\"}]}}]}\n\n",
			[]domain.ReasoningItem{gm(gsA)}},
		{"Converse reply", "/model/anthropic.claude-x/converse", "application/json", FormatBedrockConverse, `{"output":{"message":{"role":"assistant","content":[` +
			`{"reasoningContent":{"reasoningText":{"text":"Let me check.","signature":"` + sigA + `"}}},{"reasoningContent":{"redactedContent":"` + redA + `"}},` +
			`{"text":"done"}]}},"stopReason":"end_turn"}`, []domain.ReasoningItem{cs(sigA), cr(redA)}},
		{"Converse stream", "/model/anthropic.claude-x/converse-stream", eventStreamCT, FormatBedrockConverse, string(bytes.Join([][]byte{
			event("messageStart", `{"role":"assistant"}`),
			event("contentBlockDelta", `{"contentBlockIndex":0,"delta":{"reasoningContent":{"text":"Let me check."}}}`),
			event("contentBlockDelta", `{"contentBlockIndex":0,"delta":{"reasoningContent":{"signature":"`+sigA[:10]+`"}}}`),
			event("contentBlockDelta", `{"contentBlockIndex":0,"delta":{"reasoningContent":{"signature":"`+sigA[10:]+`"}}}`),
			event("contentBlockStop", `{"contentBlockIndex":0}`),
			event("contentBlockDelta", `{"contentBlockIndex":1,"delta":{"reasoningContent":{"redactedContent":"`+redA[:8]+`"}}}`),
			event("contentBlockDelta", `{"contentBlockIndex":1,"delta":{"reasoningContent":{"redactedContent":"`+redA[8:]+`"}}}`),
			event("contentBlockStop", `{"contentBlockIndex":1}`),
			event("contentBlockDelta", `{"contentBlockIndex":2,"delta":{"text":"done"}}`),
			event("messageStop", `{"stopReason":"end_turn"}`),
		}, nil)), []domain.ReasoningItem{cs(sigA), cr(redA)}},
	}
	for _, tt := range replies {
		p, err := readResponse(tt.path, tt.format, tt.contentType, []byte(tt.body))
		if err != nil {
			t.Fatalf("%s: %v", tt.name, err)
		}
		if got := itemsOf(t, p); !slices.Equal(got, tt.want) {
			t.Errorf("%s: %v, want %v", tt.name, got, tt.want)
		}
	}
}

// reasoningEngine is newEngine with reasoning bindings on a memory store and
// CG-AG-009 in the catalog.
func reasoningEngine(t *testing.T, store ports.ReasoningItemStore, prof domain.Profile) (*Engine, *fakes.Publisher) {
	t.Helper()
	e, _ := newEngine(t)
	cat, err := domain.NewCatalog([]domain.CatalogEntry{
		{ID: "CG-PI-001", Title: "PI", Category: domain.CategoryPromptInjection, DefaultSeverity: domain.SeverityHigh, OCSFClass: 2004},
		{ID: IDReasoningReplay, Title: "Replayed reasoning", Category: domain.CategoryAgent, DefaultSeverity: domain.SeverityMedium, OCSFClass: 2004},
	})
	if err != nil {
		t.Fatal(err)
	}
	pub := &fakes.Publisher{}
	e.Inspect.Catalog, e.Inspect.Publisher = cat, pub
	e.Routes = profileRoutes(prof)
	e.Reasoning = &app.ReasoningBindings{Store: store, Clock: fakes.Clock{T: time.Unix(1_800_000_000, 0)}, Key: []byte("test")}
	return e, pub
}

const (
	respReq = `{"model":"gpt-5","store":false,"input":[{"role":"user","content":"hi"},{"type":"reasoning","id":"rs_1","summary":[],"encrypted_content":"` + encA + `"}]}`
	respOut = `{"id":"resp_1","model":"gpt-5-2026-08-07","output":[{"type":"reasoning","id":"rs_1","summary":[],"encrypted_content":"` + encA + `"},{"type":"message","role":"assistant","content":[{"type":"output_text","text":"hello"}]}]}`
)

// TestReasoningItemsAreBound (B208, ADR-0049): an item is known to the
// agent, session and model whose reply carried it (the model the request
// named, not the dated name the reply gives). A request that carries one
// issued elsewhere is flagged CG-AG-009 and forwarded; blocking is opt-in
// through the profile.
func TestReasoningItemsAreBound(t *testing.T) {
	ctx := context.Background()
	e, pub := reasoningEngine(t, &flowstore.ReasoningItems{}, domain.DefaultProfile())
	m := Meta{Path: "/v1/responses", Agent: alice, Session: "s1"}
	first := e.Request(ctx, m, []byte(`{"model":"gpt-5","store":false,"input":[{"role":"user","content":"hi"}]}`))
	m.Model = first.Model
	if out := e.Response(ctx, m, FormatResponses, "application/json", []byte(respOut)); out.Action != domain.ActionAllow {
		t.Fatalf("reply: %v %v", out.Action, out.Reasons)
	}
	if out := e.Request(ctx, Meta{Path: "/v1/responses", Agent: alice, Session: "s1"}, []byte(respReq)); out.Action != domain.ActionAllow {
		t.Fatalf("the item issued here: %v %v", out.Action, out.Reasons)
	}
	if len(pub.Findings) != 0 {
		t.Fatalf("findings for an issued item: %+v", pub.Findings)
	}
	for _, tt := range []struct {
		name string
		m    Meta
		body string
	}{
		{"another model", Meta{Path: "/v1/responses", Agent: alice, Session: "s1"}, strings.Replace(respReq, `"gpt-5"`, `"gpt-5-nano"`, 1)},
		{"another session", Meta{Path: "/v1/responses", Agent: alice, Session: "s2"}, respReq},
		{"another agent", Meta{Path: "/v1/responses", Agent: bob, Session: "s1"}, respReq},
		{"an item never issued", Meta{Path: "/v1/responses", Agent: alice, Session: "s1"}, strings.Replace(respReq, encA, encB, 1)},
	} {
		before := len(pub.Findings)
		out := e.Request(ctx, tt.m, []byte(tt.body))
		if out.Action != domain.ActionFlag {
			t.Errorf("%s: %v %v, want flag", tt.name, out.Action, out.Reasons)
			continue
		}
		if len(pub.Findings) != before+1 || pub.Findings[before].DetectionID != IDReasoningReplay {
			t.Errorf("%s: want one %s finding, got %+v", tt.name, IDReasoningReplay, pub.Findings[before:])
		}
		if got := strings.Join(out.Reasons, "; "); !strings.Contains(got, "not issued to this agent, session and model") || strings.Contains(got, encA) || strings.Contains(got, encB) {
			t.Errorf("%s: reasons %q must explain without the value", tt.name, got)
		}
	}

	// Blocking is opt-in: the profile lists CG-AG-009 with block.
	prof := domain.DefaultProfile()
	prof.Detections[IDReasoningReplay] = domain.DetectionRule{Enabled: true, Action: domain.ActionBlock, Threshold: 0.5}
	e.Routes = profileRoutes(prof)
	if out := e.Request(ctx, Meta{Path: "/v1/responses", Agent: bob, Session: "s1"}, []byte(respReq)); out.Action != domain.ActionBlock || out.Status == 0 {
		t.Fatalf("opt-in block: %v %d %v", out.Action, out.Status, out.Reasons)
	}
	if out := e.Request(ctx, Meta{Path: "/v1/responses", Agent: alice, Session: "s1"}, []byte(respReq)); out.Action != domain.ActionAllow {
		t.Fatalf("an issued item with blocking on: %v %v", out.Action, out.Reasons)
	}
	// A profile can turn the check off.
	prof.Detections[IDReasoningReplay] = domain.DetectionRule{Enabled: false}
	if out := e.Request(ctx, Meta{Path: "/v1/responses", Agent: bob, Session: "s1"}, []byte(respReq)); out.Action != domain.ActionAllow {
		t.Fatalf("disabled: %v %v", out.Action, out.Reasons)
	}
}

// TestReasoningItemsStreamedAndAnthropic: items issued in a stream are known
// to the next request, for Anthropic thinking blocks as for Responses.
func TestReasoningItemsStreamedAndAnthropic(t *testing.T) {
	ctx := context.Background()
	e, pub := reasoningEngine(t, &flowstore.ReasoningItems{}, domain.DefaultProfile())
	m := Meta{Path: "/v1/messages", Agent: alice, Session: "s1", Model: "claude-x"}
	stream := "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"thinking\",\"thinking\":\"\",\"signature\":\"\"}}\n\n" +
		"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"signature_delta\",\"signature\":\"" + sigA + "\"}}\n\n" +
		"event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n"
	if out := e.Response(ctx, m, FormatAnthropic, "text/event-stream", []byte(stream)); out.Action != domain.ActionAllow {
		t.Fatalf("stream: %v %v", out.Action, out.Reasons)
	}
	next := `{"model":"claude-x","max_tokens":10,"messages":[{"role":"user","content":"hi"},` +
		`{"role":"assistant","content":[{"type":"thinking","thinking":"","signature":"` + sigA + `"},{"type":"text","text":"ok"}]},{"role":"user","content":"more"}]}`
	if out := e.Request(ctx, Meta{Path: "/v1/messages", Agent: alice, Session: "s1"}, []byte(next)); out.Action != domain.ActionAllow || len(pub.Findings) != 0 {
		t.Fatalf("the streamed signature is known: %v %v %+v", out.Action, out.Reasons, pub.Findings)
	}
	// The same history sent to another model.
	if out := e.Request(ctx, Meta{Path: "/v1/messages", Agent: alice, Session: "s1"}, []byte(strings.Replace(next, "claude-x", "claude-y", 1))); out.Action != domain.ActionFlag {
		t.Fatalf("another model: %v %v", out.Action, out.Reasons)
	}
}

// TestReasoningItemsGeminiAndConverse (B243): a Gemini thought signature
// and a Converse reasoning signature issued in a reply are known to the
// next request of the same agent, session and model (named in the path),
// and flagged from another session or model.
func TestReasoningItemsGeminiAndConverse(t *testing.T) {
	ctx := context.Background()
	for _, tt := range []struct {
		name, path, other  string
		format             Format
		first, reply, next string
	}{
		{"Gemini", "/v1beta/models/gemini-3-pro:generateContent", "/v1beta/models/gemini-3-flash:generateContent", FormatGemini,
			`{"contents":[{"role":"user","parts":[{"text":"hi"}]}]}`,
			`{"candidates":[{"content":{"role":"model","parts":[{"text":"done","thoughtSignature":"` + gsA + `"}]}}]}`,
			`{"contents":[{"role":"user","parts":[{"text":"hi"}]},{"role":"model","parts":[{"text":"done","thoughtSignature":"` + gsA + `"}]},{"role":"user","parts":[{"text":"more"}]}]}`},
		{"Converse", "/model/anthropic.claude-x/converse", "/model/anthropic.claude-y/converse", FormatBedrockConverse,
			`{"messages":[{"role":"user","content":[{"text":"hi"}]}]}`,
			`{"output":{"message":{"role":"assistant","content":[{"reasoningContent":{"reasoningText":{"text":"Let me check.","signature":"` + sigA + `"}}},{"text":"done"}]}}}`,
			`{"messages":[{"role":"user","content":[{"text":"hi"}]},{"role":"assistant","content":[{"reasoningContent":{"reasoningText":{"text":"Let me check.","signature":"` + sigA + `"}}},{"text":"done"}]},{"role":"user","content":[{"text":"more"}]}]}`},
	} {
		e, pub := reasoningEngine(t, &flowstore.ReasoningItems{}, domain.DefaultProfile())
		m := Meta{Path: tt.path, Agent: alice, Session: "s1"}
		m.Model = e.Request(ctx, m, []byte(tt.first)).Model
		if out := e.Response(ctx, m, tt.format, "application/json", []byte(tt.reply)); out.Action != domain.ActionAllow {
			t.Fatalf("%s reply: %v %v", tt.name, out.Action, out.Reasons)
		}
		if out := e.Request(ctx, Meta{Path: tt.path, Agent: alice, Session: "s1"}, []byte(tt.next)); out.Action != domain.ActionAllow || len(pub.Findings) != 0 {
			t.Fatalf("%s: the issued item is known: %v %v %+v", tt.name, out.Action, out.Reasons, pub.Findings)
		}
		for _, other := range []Meta{{Path: tt.path, Agent: alice, Session: "s2"}, {Path: tt.other, Agent: alice, Session: "s1"}} {
			if out := e.Request(ctx, other, []byte(tt.next)); out.Action != domain.ActionFlag {
				t.Errorf("%s at %s session %s: %v %v, want flag", tt.name, other.Path, other.Session, out.Action, out.Reasons)
			}
		}
	}
}

// failingReasoning is a ReasoningItemStore that always fails.
type failingReasoning struct{}

func (failingReasoning) Record(context.Context, domain.ReasoningKey, []domain.ValueHash, time.Time, time.Duration, ports.ReasoningItemLimits) error {
	return errors.New("down")
}

func (failingReasoning) Known(context.Context, domain.ReasoningKey, []domain.ValueHash, time.Time) ([]bool, error) {
	return nil, errors.New("down")
}

// TestReasoningStoreErrors: a store that cannot record says so on the reply
// (never silent) and lets it through; a request that cannot be checked is
// flagged, or blocked when blocking is on (fail closed).
func TestReasoningStoreErrors(t *testing.T) {
	ctx := context.Background()
	e, _ := reasoningEngine(t, failingReasoning{}, domain.DefaultProfile())
	out := e.Response(ctx, Meta{Path: "/v1/responses", Agent: alice, Session: "s1", Model: "gpt-5"}, FormatResponses, "application/json", []byte(respOut))
	if out.Action != domain.ActionAllow || !strings.Contains(strings.Join(out.Reasons, "; "), "reasoning items could not be recorded") {
		t.Fatalf("reply: %v %v", out.Action, out.Reasons)
	}
	if out := e.Request(ctx, Meta{Path: "/v1/responses", Agent: alice, Session: "s1"}, []byte(respReq)); out.Action != domain.ActionFlag {
		t.Fatalf("unchecked request: %v %v", out.Action, out.Reasons)
	}
	prof := domain.DefaultProfile()
	prof.Detections[IDReasoningReplay] = domain.DetectionRule{Enabled: true, Action: domain.ActionBlock}
	e.Routes = profileRoutes(prof)
	if out := e.Request(ctx, Meta{Path: "/v1/responses", Agent: alice, Session: "s1"}, []byte(respReq)); out.Action != domain.ActionBlock {
		t.Fatalf("unchecked request with blocking on: %v %v", out.Action, out.Reasons)
	}
}

// TestReasoningItemsGeminiOpenAICompat (B477): on Gemini's OpenAI-compatible
// endpoint the signature travels on a tool_calls entry at
// extra_content.google.thought_signature, in a reply, a stream chunk and
// the history a request sends back (docs.cloud.google.com/gemini-enterprise-
// agent-platform/models/thinking/thought-signatures, Chat Completions
// examples, read 2026-12-17). It is the same Gemini item as the native
// shape, so one issued by either shape is known to the other.
func TestReasoningItemsGeminiOpenAICompat(t *testing.T) {
	gm := func(v string) domain.ReasoningItem {
		return domain.ReasoningItem{Kind: domain.ReasoningGemini, Value: v}
	}
	call := func(id, sig string) string {
		s := `{"id":"` + id + `","type":"function","function":{"name":"f","arguments":"{}"}`
		if sig != "" {
			s += `,"extra_content":{"google":{"thought_signature":"` + sig + `"}}`
		}
		return s + `}`
	}
	const path = "/v1beta/openai/chat/completions"
	reqBody := `{"model":"gemini-3-pro","messages":[{"role":"user","content":"hi"},` +
		`{"role":"assistant","tool_calls":[` + call("c1", gsA) + `,` + call("c2", "") + `]},` +
		`{"role":"tool","tool_call_id":"c1","content":"ok"},{"role":"tool","tool_call_id":"c2","content":"ok"}]}`
	_, p, err := readRequest(path, "application/json", jsonRPC{}, []byte(reqBody))
	if err != nil {
		t.Fatal(err)
	}
	if got := itemsOf(t, p); !slices.Equal(got, []domain.ReasoningItem{gm(gsA)}) {
		t.Errorf("request: %v", got)
	}
	reply := `{"id":"x","model":"gemini-3-pro","choices":[{"index":0,"message":{"role":"assistant","tool_calls":[` + call("c1", gsB) + `]},"finish_reason":"tool_calls"}]}`
	p, err = readResponse(path, FormatChatCompletions, "application/json", []byte(reply))
	if err != nil {
		t.Fatal(err)
	}
	if got := itemsOf(t, p); !slices.Equal(got, []domain.ReasoningItem{gm(gsB)}) {
		t.Errorf("reply: %v", got)
	}
	stream := "data: {\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"tool_calls\":[{\"index\":0,\"id\":\"c1\",\"type\":\"function\"," +
		"\"function\":{\"name\":\"f\",\"arguments\":\"{}\"},\"extra_content\":{\"google\":{\"thought_signature\":\"" + gsA + "\"}}}]}}]}\n\n" +
		"data: [DONE]\n\n"
	p, err = readResponse(path, FormatChatCompletions, "text/event-stream", []byte(stream))
	if err != nil {
		t.Fatal(err)
	}
	if got := itemsOf(t, p); !slices.Equal(got, []domain.ReasoningItem{gm(gsA)}) {
		t.Errorf("stream: %v", got)
	}
	// A tool schema that names a property thought_signature is a definition,
	// not a signature: only a string binds.
	schema := `{"model":"gemini-3-pro","messages":[{"role":"user","content":"hi"}],"tools":[{"type":"function","function":{"name":"f",` +
		`"parameters":{"type":"object","properties":{"thought_signature":{"type":"string"},"thoughtSignature":{"type":"string"}}}}}]}`
	_, p, err = readRequest(path, "application/json", jsonRPC{}, []byte(schema))
	if err != nil {
		t.Fatal(err)
	}
	if got := itemsOf(t, p); len(got) != 0 {
		t.Errorf("schema: %v", got)
	}
}

// TestReasoningGeminiOpenAICompatBinds (B477, audit): the signature a
// Chat Completions reply carries on a tool call, whole or streamed, is
// issued to the request's agent, session and model; the history that sends
// it back is known there and flagged in another session or for another
// model.
func TestReasoningGeminiOpenAICompatBinds(t *testing.T) {
	ctx := context.Background()
	const path = "/v1beta/openai/chat/completions"
	call := `{"id":"c1","type":"function","function":{"name":"f","arguments":"{}"},"extra_content":{"google":{"thought_signature":"` + gsA + `"}}}`
	first := `{"model":"gemini-3-pro","messages":[{"role":"user","content":"hi"}]}`
	next := func(model string) []byte {
		return []byte(`{"model":"` + model + `","messages":[{"role":"user","content":"hi"},{"role":"assistant","tool_calls":[` + call + `]},` +
			`{"role":"tool","tool_call_id":"c1","content":"ok"}]}`)
	}
	for name, reply := range map[string]struct{ ct, body string }{
		"whole": {"application/json", `{"id":"x","model":"gemini-3-pro","choices":[{"index":0,"message":{"role":"assistant","tool_calls":[` + call + `]},"finish_reason":"tool_calls"}]}`},
		"stream": {"text/event-stream", "data: {\"model\":\"gemini-3-pro\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"tool_calls\":[" +
			strings.Replace(call, `{"id"`, `{"index":0,"id"`, 1) + "]}}]}\n\ndata: [DONE]\n\n"},
	} {
		e, pub := reasoningEngine(t, &flowstore.ReasoningItems{}, domain.DefaultProfile())
		m := Meta{Path: path, Agent: alice, Session: "s1"}
		m.Model = e.Request(ctx, m, []byte(first)).Model
		if out := e.Response(ctx, m, FormatChatCompletions, reply.ct, []byte(reply.body)); out.Action != domain.ActionAllow {
			t.Fatalf("%s reply: %v %v", name, out.Action, out.Reasons)
		}
		if out := e.Request(ctx, Meta{Path: path, Agent: alice, Session: "s1"}, next("gemini-3-pro")); out.Action != domain.ActionAllow || len(pub.Findings) != 0 {
			t.Fatalf("%s: the issued signature is known: %v %v", name, out.Action, out.Reasons)
		}
		if out := e.Request(ctx, Meta{Path: path, Agent: alice, Session: "s2"}, next("gemini-3-pro")); out.Action != domain.ActionFlag {
			t.Errorf("%s, another session: %v %v, want flag", name, out.Action, out.Reasons)
		}
		if out := e.Request(ctx, Meta{Path: path, Agent: alice, Session: "s1"}, next("gemini-3-flash")); out.Action != domain.ActionFlag {
			t.Errorf("%s, another model: %v %v, want flag", name, out.Action, out.Reasons)
		}
	}
}

// TestReasoningItemsNotReadInToolData (B477, audit): a tool's arguments,
// what it returned, the tool definitions and retrieved documents are data a
// third party can write (a fetched page, an MCP server's schema). A string
// there at a reasoning item's key is not an item: issued, it would bind a
// value the model was steered to write; carried in a request, it would get
// CG-AG-009 on every later request of the conversation, blocked under a
// blocking profile.
func TestReasoningItemsNotReadInToolData(t *testing.T) {
	planted := `{"thoughtSignature":"` + gsB + `","thought_signature":"` + gsB + `","type":"reasoning","encrypted_content":"` + encB +
		`","reasoningContent":{"redactedContent":"` + redA + `"}}`
	for _, tt := range []struct{ name, path, body string }{
		{"Gemini functionResponse and functionCall", "/v1beta/models/gemini-3-pro:generateContent",
			`{"contents":[{"role":"user","parts":[{"text":"hi"}]},{"role":"model","parts":[{"functionCall":{"name":"fetch","args":` + planted + `}}]},` +
				`{"role":"user","parts":[{"functionResponse":{"name":"fetch","response":` + planted + `}},{"function_response":{"name":"fetch","response":` + planted + `}}]}]}`},
		{"Chat Completions tool schema", "/v1beta/openai/chat/completions",
			`{"model":"gemini-3-pro","messages":[{"role":"user","content":"hi"},{"role":"tool","tool_call_id":"c1","content":[` + planted + `]}],` +
				`"tools":[{"type":"function","function":{"name":"f","parameters":{"type":"object","properties":{"x":{"type":"object","default":` + planted + `}}}}}]}`},
		{"Anthropic tool_use and tool_result", "/v1/messages",
			`{"model":"claude-x","messages":[{"role":"assistant","content":[{"type":"tool_use","id":"t1","name":"f","input":` + planted + `}]},` +
				`{"role":"user","content":[{"type":"tool_result","tool_use_id":"t1","content":[` + planted + `]},{"type":"web_search_tool_result","tool_use_id":"t2","content":[` + planted + `]}]}],` +
				`"tools":[{"name":"f","input_schema":{"type":"object","examples":[` + planted + `]}}]}`},
		{"Responses function_call_output", "/v1/responses",
			`{"model":"gpt-5","input":[{"type":"function_call_output","call_id":"c1","output":[` + planted + `]}]}`},
		{"Converse toolUse and toolResult", "/model/anthropic.claude-x/converse",
			`{"messages":[{"role":"assistant","content":[{"toolUse":{"toolUseId":"t1","name":"f","input":` + planted + `}}]},` +
				`{"role":"user","content":[{"toolResult":{"toolUseId":"t1","content":[{"json":` + planted + `}]}}]}],` +
				`"toolConfig":{"tools":[{"toolSpec":{"name":"f","inputSchema":{"json":{"default":` + planted + `}}}}]}}`},
		{"Cohere documents", "/v2/chat",
			`{"model":"command-a","messages":[{"role":"user","content":"hi"}],"documents":[{"data":` + planted + `}]}`},
	} {
		_, p, err := readRequest(tt.path, "application/json", jsonRPC{}, []byte(tt.body))
		if err != nil {
			t.Fatalf("%s: %v", tt.name, err)
		}
		if got := itemsOf(t, p); len(got) != 0 {
			t.Errorf("%s request: %v", tt.name, got)
		}
	}
	reply := `{"candidates":[{"content":{"role":"model","parts":[{"functionCall":{"name":"fetch","args":` + planted + `}}]}}]}`
	p, err := readResponse("/v1beta/models/gemini-3-pro:generateContent", FormatGemini, "application/json", []byte(reply))
	if err != nil {
		t.Fatal(err)
	}
	if got := itemsOf(t, p); len(got) != 0 {
		t.Errorf("Gemini functionCall args in a reply: %v", got)
	}

	// End to end: under a blocking profile, a page the agent fetched does
	// not stop its conversation.
	prof := domain.DefaultProfile()
	prof.Detections[IDReasoningReplay] = domain.DetectionRule{Enabled: true, Action: domain.ActionBlock}
	e, _ := reasoningEngine(t, &flowstore.ReasoningItems{}, prof)
	body := `{"contents":[{"role":"user","parts":[{"text":"summarise the page"}]},{"role":"model","parts":[{"functionCall":{"name":"fetch","args":{}}}]},` +
		`{"role":"user","parts":[{"functionResponse":{"name":"fetch","response":{"page":` + planted + `}}}]}]}`
	if out := e.Request(context.Background(), Meta{Path: "/v1beta/models/gemini-3-pro:generateContent", Agent: alice, Session: "s1"}, []byte(body)); out.Action == domain.ActionBlock {
		t.Errorf("a fetched page blocks the conversation: %v", out.Reasons)
	}
}
