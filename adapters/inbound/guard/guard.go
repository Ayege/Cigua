package guard

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

// Price is the USD price per 1K tokens for a model.
type Price struct {
	In, Out float64
	// CacheRead and CacheWrite price the input tokens the provider read
	// from or wrote to its prompt cache. Nil: In.
	CacheRead, CacheWrite *float64
}

// Engine applies Cigua inspection to wire-format requests and responses.
type Engine struct {
	Inspect   *app.InspectContent
	ToolCalls *app.DecideToolCall // optional: agent tool-call authorization
	// Routes resolves what the configuration says about a route (Route).
	// Nil: every route has the default profile and nothing else.
	Routes func(route string) Route
	// AgentPolicy resolves the AgentPolicy for a workload identity.
	AgentPolicy func(agent string) (domain.AgentPolicy, bool)
	// RequireAgentPolicy blocks tool calls from identities without a policy
	// (zero trust). When HasAgentPolicies is set and reports false (no
	// AgentPolicy is configured at all), there is nothing to enforce and
	// tool calls pass.
	RequireAgentPolicy bool
	// HasAgentPolicies reports whether any AgentPolicy is loaded.
	HasAgentPolicies func() bool
	Prices           map[string]Price
	// PriceFor overrides Prices (used for hot-reloadable configuration).
	PriceFor func(model string) (Price, bool)
	Metrics  *Metrics
	// OnBlockedPrompt receives blocked prompts for the red-team feedback loop
	// (opt-in: payload retention).
	OnBlockedPrompt func(domain.Content, domain.Verdict)
	// Budget enforces per-route tokens-per-minute limits (GatewayPolicy).
	Budget *MinuteLimit
	// Requests enforces per-route requests-per-minute limits (GatewayPolicy).
	Requests *MinuteLimit
	// Decisions records what the guard refuses on its own, outside the use
	// cases that record theirs: quarantine, an unreadable body, a limit, MCP
	// authorization, a missing credential. Nil records nothing.
	Decisions *app.DecisionLog
	// Approvals implements human-in-the-loop for require_approval decisions.
	Approvals *app.ApproveToolCalls
	// Decode bounds Content-Encoding decompression (zero value: defaults).
	Decode DecodeLimits
	// Extract turns images, audio and files into text before inspection
	// (Phase 15, ADR-0014). Nil: every part is unresolved and follows the
	// profile's multimodal policy.
	Extract *app.ExtractParts
	// Now is the clock for token checks (default time.Now).
	Now func() time.Time
	// Broker mints upstream credentials for routes that name an audience
	// (Route.Credential, Phase 17.1). The agent then never holds them.
	Broker ports.CredentialBroker
	// Quarantine is the kill switch (Phase 17.9): all traffic of a listed
	// identity is blocked, requests and in-flight responses.
	Quarantine *app.Quarantines
	// A2A binds A2A contexts and tasks to the identity that first used
	// them; another identity's use is blocked (ADR-0048). Nil: off.
	A2A *app.A2ABindings
	// Sessions resolves session ids (ADR-0044; see Session). Nil: no session
	// keys, so claims are refused for a policy that names keys.
	Sessions *app.SessionIdentity
	// Reasoning binds encrypted reasoning items to the agent, session and
	// model whose reply carried them; a request that carries another is
	// flagged, or blocked when the profile says so (ADR-0049). Nil:
	// off.
	Reasoning *app.ReasoningBindings
}

// Meta describes one exchange.
type Meta struct {
	RequestID string
	Path      string
	Route     string
	Agent     string // SPIFFE id of the caller
	Peer      string // A2A target agent identity or MCP server name
	Session   string // task or session id, as Engine.Session resolved it (ADR-0044)
	// Config is Route's configuration as Engine.Resolve resolved it for the
	// whole exchange: the adapters resolve it at request headers, so the
	// header, body and reply phases of one request read one configuration.
	// Nil: each call resolves Route.
	Config *Route
	// SessionSource says where Session came from; decisions record it.
	SessionSource domain.SessionOrigin
	// Lineage is the task that started this one, as Engine.Session
	// resolved it (a signed claim's act chain, or the client's
	// x-cigua-parent-session where it counts): its flow state counts for
	// this session's tool calls (ADR-0016). ParentSource says where the
	// parent came from, or why the client's was ignored.
	domain.Lineage
	// Conversation is the fingerprint of a chat conversation without a
	// session id (Outcome.Conversation of the request), for session
	// assessment of the response (ADR-0036).
	Conversation string
	Method       string // HTTP method (signing forwarded AWS requests)
	Grounding    []byte // reference context for grounding checks
	// Query is the request's last user message (Outcome.Query of the
	// request): detectors judge the response against it.
	Query []byte
	// System is the request's system prompt (Outcome.System of the request),
	// for the prompt-leak rule on the response.
	System []byte
	// RequestEncoding and ResponseEncoding are the Content-Encoding header
	// values; non-identity bodies are decoded before inspection.
	RequestEncoding, ResponseEncoding string
	// ContentType is the request's Content-Type: a form body is split into
	// its fields and files for inspection.
	ContentType string
	// SignedBody reports that the agent signed the request over its body
	// (SignsBody): a redaction would break the signature.
	SignedBody bool
	// BodyDigests are the request's digest and checksum headers
	// (guard.BodyDigests): removed when the guard forwards another body.
	BodyDigests []string
	// ReplyDigests are the reply's digest and checksum headers
	// (guard.BodyDigests): removed when the client gets another body than
	// the upstream's.
	ReplyDigests []string
	// Untrusted lists, as "name=value", identity and x-cigua-* headers the
	// guard did not read because no authenticated gateway set them
	// (ADR-0042, ADR-0043). Decisions record them; nothing matches them.
	Untrusted []string
	// PromptOrigin is what the caller says of the text of its prompt
	// (PromptOrigin of the PromptOriginHeader lines): "untrusted", "unknown",
	// or "" when it says nothing.
	PromptOrigin string
	// Model is the model the request named (Outcome.Model of the request):
	// the encrypted reasoning items of the reply are bound to it, not to the
	// dated name a reply may give. Empty: the reply's model.
	Model string
	// Listing says that the request asked an MCP server only for what it says
	// of itself (Outcome.Listing of the request): the reply is a definition
	// for flow control, not content the session read.
	Listing bool
	// Called are the MCP calls the request made (Outcome.Called of the
	// request): the reply is their result, for the policy's order rules.
	Called []domain.CallResult
}

// Outcome is the decision for one message.
type Outcome struct {
	Action   domain.Action
	Status   int    // HTTP status for an immediate (block) response
	Body     []byte // replacement body when Mutated or blocked
	Mutated  bool
	Reasons  []string
	Verdicts []domain.Verdict
	Format   Format
	Model    string
	Stream   bool
	Prompt   []byte // request prompt text (for response grounding)
	System   []byte // request system text (for the response prompt-leak rule)
	// Query is the request's last user message as forwarded, so as redacted:
	// pass it as Meta.Query when inspecting the response.
	Query []byte
	// Conversation is the request's conversation fingerprint (ADR-0036):
	// pass it as Meta.Conversation when inspecting the response.
	Conversation string
	// Listing reports an MCP request whose reply holds the server's own
	// definitions (mcpListing): pass it as Meta.Listing when inspecting the
	// response.
	Listing bool
	// Called are the calls of an MCP request that goes on: pass it as
	// Meta.Called when inspecting the response.
	Called []domain.CallResult
	// ApprovalIDs are pending approvals a human must decide (require_approval).
	ApprovalIDs []string
	// Decoded reports that the body arrived Content-Encoded and was decoded
	// for inspection; see DropContentEncoding.
	Decoded bool
	// SetHeaders and RemoveHeaders change the forwarded message's headers:
	// the request's (an injected upstream credential, the digests of a
	// redacted body) or the reply's (the digests of a reply the client gets
	// in place of the upstream's). Values are secrets: never logged and
	// never returned by the Scan API.
	SetHeaders    map[string]string
	RemoveHeaders []string
}

// Unmeasured says what failed while the exchange was inspected
// (domain.Verdict.Unmeasured), or "" when nothing did.
func (o Outcome) Unmeasured() string {
	for _, v := range o.Verdicts {
		if why := v.Unmeasured(); why != "" {
			return why
		}
	}
	return ""
}

// ActionHeader is the reply header that tells the client what the guard
// decided on the exchange: the stricter of the request's and the reply's
// actions. ext_proc and the local guard set it on replies only:
// on a forwarded request it would tell the upstream instead.
const ActionHeader = "X-Cigua-Action"

// StreamedAction is the ActionHeader value of a reply inspected in windows
// (ADR-0031), whose headers go out before any of it is inspected:
// "windowed", or the request's action when that was not allow. A block later
// in the stream ends it with an error event.
func StreamedAction(request domain.Action) string {
	if request != domain.ActionAllow {
		return request.String()
	}
	return "windowed"
}

// ReplyAction is the ActionHeader value of a reply inspected whole: the
// stricter of the request's action and the reply's.
func ReplyAction(request, reply domain.Action) string {
	return domain.Stricter(request, reply).String()
}

// DropContentEncoding reports whether the body the caller forwards is
// identity-encoded while the original was not, so the Content-Encoding header
// must be removed: a block or approval reply, or a rewrite of a decoded body.
func (o Outcome) DropContentEncoding() bool {
	return o.held() || (o.Mutated && o.Decoded)
}

// held reports a block or a held call: the caller answers with Body in
// place of the message.
func (o Outcome) held() bool {
	return o.Action == domain.ActionBlock || o.Action == domain.ActionRequireApproval
}

// Route is what the configuration says about one route: its
// SecurityProfile and what its GatewayPolicy sets. Each call of the Engine
// resolves it once (Engine.Route), so a configuration reloaded during the
// call cannot give it parts of two configurations; an adapter
// resolves it once for a whole exchange (Engine.Resolve).
type Route struct {
	// Profile is the route's SecurityProfile, or the default one.
	Profile domain.Profile
	// Protocols are the protocols the route is configured for
	// (domain.GatewayRoute.Carries). The guard reads MCP and A2A from them:
	// a body on such a route is a JSON-RPC message (jsonRPC). None: the
	// body and the path decide.
	Protocols []domain.Protocol
	// MCPAuth is the OAuth 2.1 enforcement policy of a route that fronts an
	// MCP server, or nil (Phase 17.4).
	MCPAuth *MCPAuthPolicy
	// Credential names the audience whose credential the guard injects
	// upstream; an empty audience names none (Phase 17.1).
	Credential CredentialRoute
}

// Route resolves route (Routes); without a resolver, the default profile.
func (e *Engine) Route(route string) Route {
	if e.Routes == nil {
		return Route{Profile: domain.DefaultProfile()}
	}
	return e.Routes(route)
}

// Resolve resolves m's route for the whole exchange (Meta.Config). The
// adapters call it at request headers, so a configuration reloaded between
// the phases of one request cannot give its headers, its body and its reply
// two configurations.
func (e *Engine) Resolve(m *Meta) {
	rt := e.Route(m.Route)
	m.Config = &rt
}

// routeOf is m's route: as resolved for its exchange (Meta.Config), or
// resolved now.
func (e *Engine) routeOf(m Meta) Route {
	if m.Config != nil {
		return *m.Config
	}
	return e.Route(m.Route)
}

// agentPolicy is the AgentPolicy of agent; ok is false when none covers it
// or no resolver is set.
func (e *Engine) agentPolicy(agent string) (domain.AgentPolicy, bool) {
	if e.AgentPolicy == nil {
		return domain.AgentPolicy{}, false
	}
	return e.AgentPolicy(agent)
}

// Request inspects a request body.
func (e *Engine) Request(ctx context.Context, m Meta, body []byte) Outcome {
	if out, ok := e.quarantined(m, domain.DirectionPrompt); ok {
		return out
	}
	if out, refused := e.RefuseRate(m); refused {
		return out
	}
	// One limit, as received and decoded, whatever the adapter.
	lim := e.Decode.requests()
	if err := lim.bound(len(body)); err != nil {
		return e.refuseEncoding(m, DetectFormat(m.Path, nil), domain.DirectionPrompt, err)
	}
	body, decoded, derr := Decode(m.RequestEncoding, body, lim)
	if derr != nil {
		return e.refuseEncoding(m, DetectFormat(m.Path, nil), domain.DirectionPrompt, derr)
	}
	rt := e.routeOf(m)
	f, p, err := readRequest(m.Path, m.ContentType, rt.jsonRPC(), body)
	p.nameNoAuthor()
	out := Outcome{Format: f, Decoded: decoded}
	if err != nil {
		// A body the guard cannot read the way the upstream will (malformed
		// or too deeply nested JSON, duplicate keys, a loose JSON-RPC
		// envelope, a form it cannot split): never forwarded, whatever the
		// failure mode (SEC-01).
		return e.refuse(m, f, domain.DirectionPrompt, http.StatusBadRequest, "uninspectable body: "+err.Error())
	}
	if rt.MCPAuth != nil && bodyToken(m.ContentType, body, p) {
		// RFC 6750 §2.2: a token in a form body. The MCP route takes it only
		// in the Authorization header, so it never reaches the server.
		return e.refuse(m, f, domain.DirectionPrompt, http.StatusBadRequest, "MCP authorization: access token in the request body")
	}
	if protocolOf(f) == domain.ProtocolLLMChat {
		// A provider path names the model and the stream verb; not for a
		// JSON-RPC body sent to such a path.
		if p.model == "" {
			p.model = modelFromPath(m.Path)
		}
		if streamPath(m.Path) {
			p.stream = true // Bedrock converse-stream, Gemini streamGenerateContent
		}
	}
	out.Model, out.Stream = p.model, p.stream
	out.Listing = f == FormatMCP && mcpListing(p.doc)
	prof := rt.Profile
	if e.Budget != nil && !e.Budget.Allow(m.Route) {
		ref := e.refuseLimit(m, f, "token budget exceeded", "token_budget")
		ref.Decoded, ref.Model, ref.Stream = out.Decoded, out.Model, out.Stream
		return ref
	}
	if m.Session == "" && m.Conversation == "" {
		m.Conversation = e.conversation(ctx, m, prof, p, &out)
	}
	out.Conversation = m.Conversation
	e.extractParts(ctx, m, prof, p, protocolOf(f), &out)
	e.inspect(ctx, m, prof, p, protocolOf(f), &out)
	if out.Action != domain.ActionBlock {
		e.authorizeCalls(ctx, m, prof, p, &out)
	}
	if out.Action != domain.ActionBlock {
		// Encrypted reasoning issued to another agent, session or model.
		e.checkReasoning(ctx, m, prof, p, &out)
	}
	if out.Action != domain.ActionBlock {
		// History held at the provider, for profiles that list CG-MT-003.
		e.checkProviderHistory(ctx, m, prof, p, &out)
	}
	if out.Action != domain.ActionBlock {
		// Only a request that may go on claims its A2A ids.
		e.bindA2A(ctx, m, p.a2aRefs, nil, domain.DirectionPrompt, &out)
	}
	switch protocolOf(f) {
	case domain.ProtocolLLMChat:
		e.recordOrder(ctx, m, chatResults(p.doc), p, &out)
	case domain.ProtocolMCP:
		e.recordOrder(ctx, m, nil, p, &out)
		if len(p.allowed) == 1 && !out.held() { // a batch's replies do not say which call each answers
			out.Called = []domain.CallResult{{CallID: p.allowed[0].CallID, Tool: p.allowed[0].Tool}}
		}
	}
	var prompt, system []string
	for _, s := range p.segments {
		if s.dir == domain.DirectionPrompt {
			prompt = append(prompt, s.text)
			if s.role == roleSystem {
				system = append(system, s.text)
			}
		}
	}
	out.System = []byte(strings.Join(system, "\n\n"))
	out.Prompt = []byte(strings.Join(prompt, "\n\n"))
	e.keepSignature(m, rt, &out)
	e.finish(p, &out)
	// Read from the document after the redactions: the question the model
	// is asked.
	out.Query = []byte(lastUserText(f, p.doc))
	e.injectCredential(ctx, m, rt, p, body, &out)
	if out.Mutated {
		// The digests describe the agent's bytes, not the ones forwarded.
		out.RemoveHeaders = append(out.RemoveHeaders, m.BodyDigests...)
	}
	return out
}

// RefuseRate counts one request of m's route and refuses it with a 429 when
// the route is past its requests per minute. Request calls it for every
// request it inspects; an adapter calls it for a request that never reaches
// Request because it has no body.
func (e *Engine) RefuseRate(m Meta) (Outcome, bool) {
	if e.Requests == nil || e.Requests.Take(m.Route) {
		return Outcome{}, false
	}
	return e.refuseLimit(m, DetectFormat(m.Path, nil), "request limit exceeded", "request_limit"), true
}

// refuseLimit is the 429 of a route past one of its limits.
func (e *Engine) refuseLimit(m Meta, f Format, what, code string) Outcome {
	out := e.refuse(m, f, domain.DirectionPrompt, http.StatusTooManyRequests, what+" for route "+m.Route)
	out.Body, _ = json.Marshal(map[string]any{"error": map[string]any{"message": "Cigua: " + what, "type": "rate_limit_exceeded", "code": code}})
	return out
}

// keepSignature blocks a redaction of a body the agent signed: the
// signature covers the body's hash, so the upstream would refuse the
// changed body, and the decision would claim a redaction that never
// reached it. On a credential route the agent's signing headers are
// replaced and the guard signs what it forwards, so the redaction stands.
func (e *Engine) keepSignature(m Meta, rt Route, out *Outcome) {
	if !m.SignedBody || out.Action != domain.ActionRedact || !out.Mutated {
		return
	}
	if e.injects(rt) {
		return
	}
	e.blockRequest(m, out, "the agent signed the request body (AWS SigV4) and the guard holds no credential to sign it again; a redaction would break the signature, so the request is blocked")
}

// guardVerdict adds a verdict the guard decided itself on c: action, for
// reason. With finding, the finding for id is published too, so the decision
// reaches the bus and the reports like a detector's.
func (e *Engine) guardVerdict(ctx context.Context, m Meta, c domain.Content, id domain.DetectionID, reason string, action domain.Action, finding bool, out *Outcome) {
	v := domain.Verdict{RequestID: m.RequestID, Action: action, Reasons: []string{reason}}
	if finding && e.Inspect != nil {
		if det, f, ok := e.Inspect.Report(ctx, id, reason, c, action); ok {
			v.Detections, v.Findings = append(v.Detections, det), append(v.Findings, f)
		}
	}
	e.observe(m.Route, c.Protocol, c.Direction, v)
	e.record(ctx, m, c.Protocol, c.Direction, v)
	out.Verdicts = append(out.Verdicts, v)
	out.Reasons = append(out.Reasons, v.Reasons...)
	out.Action = domain.Stricter(out.Action, action)
}

// blockRequest makes out a block of m's request for reason, recorded as a
// verdict of its own.
func (e *Engine) blockRequest(m Meta, out *Outcome, reason string) {
	v := domain.Verdict{RequestID: m.RequestID, Action: domain.ActionBlock, Reasons: []string{reason}}
	out.Action = domain.ActionBlock
	out.Reasons = append(out.Reasons, reason)
	out.Verdicts = append(out.Verdicts, v)
	e.record(context.Background(), m, protocolOf(out.Format), domain.DirectionPrompt, v)
}

// record writes a verdict the guard reached itself to the decision log. The
// use cases (InspectContent, DecideToolCall) record their own.
func (e *Engine) record(ctx context.Context, m Meta, proto domain.Protocol, d domain.Direction, v domain.Verdict) {
	c := contentFor(m)
	c.Protocol, c.Direction = proto, d
	e.Decisions.RecordVerdict(ctx, c, v)
}

// jsonRPC is what a route's configuration says about JSON-RPC.
type jsonRPC struct {
	// on: the route carries MCP or A2A, so a body that names a method is a
	// JSON-RPC message and must be one.
	on bool
	// format is FormatMCP or FormatA2A when the route carries exactly one
	// of them: every JSON-RPC message on it is read as that protocol, since
	// the two share method names.
	format Format
}

// jsonRPC reads the route's JSON-RPC protocols (Protocols).
func (r Route) jsonRPC() jsonRPC {
	var mcp, a2a bool
	for _, p := range r.Protocols {
		mcp = mcp || p == domain.ProtocolMCP
		a2a = a2a || p == domain.ProtocolA2A
	}
	rpc := jsonRPC{on: mcp || a2a}
	switch {
	case mcp && !a2a:
		rpc.format = FormatMCP
	case a2a && !mcp:
		rpc.format = FormatA2A
	}
	return rpc
}

// of returns the format of a message the body and path read as f: the
// route's JSON-RPC protocol for a JSON-RPC message, when the route names
// one.
func (rpc jsonRPC) of(f Format) Format {
	if rpc.format != "" && (f == FormatMCP || f == FormatA2A) {
		return rpc.format
	}
	return f
}

// Response inspects a response body for a request of format reqFormat.
func (e *Engine) Response(ctx context.Context, m Meta, reqFormat Format, contentType string, body []byte) Outcome {
	return e.response(ctx, m, e.routeOf(m), reqFormat, contentType, body)
}

// Reply is Response for a reply given without its request (the Scan API's
// POST /v1/scan/message): its format is what m.Path and the body say
// (DetectFormat), with a JSON-RPC message read as the route's protocol when
// the route carries only one, as Request reads a request.
func (e *Engine) Reply(ctx context.Context, m Meta, contentType string, body []byte) Outcome {
	rt := e.routeOf(m)
	return e.response(ctx, m, rt, rt.jsonRPC().of(DetectFormat(m.Path, body)), contentType, body)
}

// response is Response on the route rt, resolved by the caller. A reply the
// client gets in place of the upstream's goes without the upstream's digest
// and checksum headers, which describe the upstream's bytes.
func (e *Engine) response(ctx context.Context, m Meta, rt Route, reqFormat Format, contentType string, body []byte) Outcome {
	out := e.inspectReply(ctx, m, rt, reqFormat, contentType, body)
	if out.Mutated || out.held() {
		out.RemoveHeaders = append(out.RemoveHeaders, m.ReplyDigests...)
	}
	return out
}

// inspectReply decides on a reply: response without its header changes.
func (e *Engine) inspectReply(ctx context.Context, m Meta, rt Route, reqFormat Format, contentType string, body []byte) Outcome {
	if out, ok := e.quarantined(m, domain.DirectionResponse); ok {
		return out // drain: an in-flight reply does not reach a quarantined agent
	}
	// The reply is bounded as received too, not only once decoded: an
	// identity reply over the limit is refused like one that decodes past
	// it, and an adapter can stop reading past MaxReply.
	if err := e.Decode.withDefaults().bound(len(body)); err != nil {
		return e.refuseEncoding(m, reqFormat, domain.DirectionResponse, err)
	}
	body, decoded, derr := Decode(m.ResponseEncoding, body, e.Decode)
	if derr != nil {
		return e.refuseEncoding(m, reqFormat, domain.DirectionResponse, derr)
	}
	out := Outcome{Format: reqFormat, Decoded: decoded}
	p, err := readResponse(m.Path, reqFormat, contentType, body)
	if err != nil {
		return e.refuse(m, reqFormat, domain.DirectionResponse, http.StatusBadGateway, "uninspectable upstream body: "+err.Error())
	}
	out.Stream = p.stream
	if p.model == "" && protocolOf(reqFormat) == domain.ProtocolLLMChat {
		// As in Request: not for a JSON-RPC reply on a provider path.
		p.model = modelFromPath(m.Path)
	}
	out.Model = p.model
	if p.usageIn == 0 && p.usageOut == 0 {
		// The upstream reported no usage (e.g. a stream without
		// include_usage): estimate, so the token budget still counts it.
		for _, s := range p.segments {
			p.usageOut += (len(s.text) + 3) / 4
		}
	}
	e.recordUsage(m.Route, p)
	prof := rt.Profile
	m.Conversation = e.replyConversation(ctx, m, prof, p, &out)
	if m.Listing {
		p.answersDefine()
	}
	e.extractParts(ctx, m, prof, p, protocolOf(reqFormat), &out)
	e.inspect(ctx, m, prof, p, protocolOf(reqFormat), &out)
	if out.Action != domain.ActionBlock {
		e.authorizeCalls(ctx, m, prof, p, &out)
	}
	if out.Action != domain.ActionBlock {
		// A reply binds the new A2A ids it names to the caller, and is
		// blocked when it names or lists another identity's.
		e.bindA2A(ctx, m, p.a2aRefs, p.a2aListed, domain.DirectionResponse, &out)
	}
	e.issueReasoning(ctx, m, p, &out) // Whatever the verdict
	if p.stream && out.Action == domain.ActionRedact {
		// Cannot rewrite a reassembled stream faithfully: block instead.
		out.Action = domain.ActionBlock
		out.Reasons = append(out.Reasons, "redaction of streamed responses is not supported; blocked")
	}
	var results []domain.CallResult
	if p.answered {
		results = m.Called
	}
	e.recordOrder(ctx, m, results, p, &out)
	e.finish(p, &out)
	return out
}

// readResponse parses a reply the way its client will read it: a stream
// (AWS event stream, SSE, NDJSON) or one document. An error is a reply the
// guard cannot read that way: it is never forwarded (SEC-01).
func readResponse(path string, reqFormat Format, contentType string, body []byte) (*parsed, error) {
	switch {
	case isEventStream(contentType), hasEventPrelude(body):
		// The bytes decide too: a wrong Content-Type must not turn frames
		// with a tool call into opaque text.
		p, err := parseEventStream(reqFormat, body)
		if err == nil && !isEventStream(contentType) && !bedrockStreamRoute(reqFormat, path) {
			// Nothing says the client decodes frames: what it would read
			// as text is inspected as well.
			p.segments = append(p.segments, segment{dir: domain.DirectionResponse, text: string(body)})
		}
		return p, err
	case bedrockStreamRoute(reqFormat, path) && len(bytes.TrimSpace(body)) > 0:
		// Not an event stream: the SDK reads only a JSON error document.
		p, err := parseResponse(reqFormat, body)
		if errors.Is(err, errMalformed) {
			err = errEventStream
		}
		return p, err
	case isSSE(contentType, body):
		events := sseEvents(body)
		if len(events) > 0 || !looksJSON(body) {
			p, err := parseStream(reqFormat, events)
			if err == nil && !isSSEType(contentType) {
				// Only the bytes said stream: a client that trusts the label
				// reads the whole body as text, lines outside events included
				// (FuzzCanaryReply).
				dir := domain.DirectionResponse
				if reqFormat == FormatMCP {
					dir = domain.DirectionToolResult
				}
				p.segments = append(p.segments, segment{dir: dir, text: string(body)})
			}
			return p, err
		}
		// Labelled a stream but a JSON document with no events: read it as
		// a document, as a client that ignores the label does.
	}
	f := reqFormat
	if f == FormatText && looksJSON(body) {
		f = DetectFormat("", body) // a JSON reply to a request the guard saw as text
	}
	// A lenient client skips one BOM; a strict one fails either way.
	p, err := parseResponse(f, bytes.TrimPrefix(body, utf8BOM))
	switch {
	case err == nil:
		return p, nil
	case fatalJSON(err):
		return nil, err
	}
	if events, ok := ndjsonEvents(body); ok {
		return parseStream(reqFormat, events)
	}
	if claimsJSON(body) {
		// A client may still read it as JSON (NaN, trailing bytes, UTF-16):
		// as raw text its tool calls and tool results would go unchecked.
		return nil, fmt.Errorf("%w: reply is not strict JSON", errMalformed)
	}
	dir := domain.DirectionResponse
	if reqFormat == FormatMCP {
		dir = domain.DirectionToolResult // what an MCP server returns is a tool result: untrusted
	}
	return textDoc(dir, body)
}

// claimsJSON reports a body that some client reads as a JSON document: it
// starts like one (after a BOM), or it is UTF-16 or UTF-32 as Python's
// json.loads and Jackson tell it (wideEncoding).
func claimsJSON(body []byte) bool {
	width, _, _ := wideEncoding(body)
	return width > 0 || looksJSON(body)
}

func protocolOf(f Format) domain.Protocol {
	switch f {
	case FormatMCP:
		return domain.ProtocolMCP
	case FormatA2A:
		return domain.ProtocolA2A
	}
	return domain.ProtocolLLMChat
}

const sep = app.PartSeparator

// inspect runs InspectContent once per direction over the joined segments.
func (e *Engine) inspect(ctx context.Context, m Meta, prof domain.Profile, p *parsed, proto domain.Protocol, out *Outcome) {
	// Group by direction and role: trusted system instructions are inspected
	// separately (role=system) so user-input classifiers do not run on them.
	groups := map[string][]int{}
	for i, s := range p.segments {
		k := string(s.dir) + "\x00" + s.role + "\x00" + s.source
		groups[k] = append(groups[k], i)
	}
	keys := make([]string, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, key := range keys {
		ds, rest, _ := strings.Cut(key, "\x00")
		role, source, _ := strings.Cut(rest, "\x00")
		d := domain.Direction(ds)
		idx := groups[key]
		if source != "" {
			// Hidden text goes first: the part's text as written holds it
			// too, and a detector that reports its first match then points
			// into the hidden range (CG-PI-005). The text of parts has no
			// setter, so the order changes no redaction.
			slices.SortStableFunc(idx, func(a, b int) int { return hiddenFirst(p.segments[a].hidden, p.segments[b].hidden) })
		}
		texts := make([]string, len(idx))
		var origins []domain.Origin
		var hidden []domain.Span
		var sources []domain.SourceRange
		server := ""
		if d == domain.DirectionToolResult && proto == domain.ProtocolMCP {
			server = m.Peer
		}
		off := 0
		for i, j := range idx {
			seg := p.segments[j]
			texts[i] = seg.text
			if i > 0 {
				off += len(sep)
			}
			if seg.origin != "" {
				origins = append(origins, domain.Origin{Start: off, End: off + len(seg.text), Kind: seg.origin})
			}
			if seg.hidden {
				hidden = append(hidden, domain.Span{Start: off, End: off + len(seg.text)})
			}
			if d == domain.DirectionToolResult {
				ref := seg.result
				if proto != domain.ProtocolLLMChat {
					ref = callRef{} // the server or peer wrote every field of it
				}
				sources = addSource(sources, off, off+len(seg.text), ref, server)
			}
			off += len(seg.text)
		}
		joined := strings.Join(texts, sep)
		attrs := map[string]string{"route": m.Route, "model": p.model, app.AttrAgent: m.Agent, app.AttrSession: m.Session, "format": string(p.format)}
		if m.SessionSource != "" {
			attrs[app.AttrSessionSource] = string(m.SessionSource)
		}
		if role != "" {
			attrs[app.AttrRole] = role
		}
		if m.Conversation != "" {
			attrs[app.AttrConversation] = m.Conversation
		}
		if source != "" {
			// The text of parts: core derives the multimodal ids
			// (CG-PI-004/005, CG-DLP-003) from the kind and hidden ranges.
			attrs[app.AttrPartKind] = source
		}
		if m.PromptOrigin != "" && d == domain.DirectionPrompt && role == "" {
			attrs[app.AttrProvenance] = m.PromptOrigin
		}
		// Provenance (ADR-0016) is decided and recorded by InspectContent
		// from the direction, protocol, role and part kind given here.
		c := domain.Content{RequestID: m.RequestID, Direction: d, Protocol: proto, Body: []byte(joined), Attributes: attrs, Origins: origins, Hidden: hidden, Sources: sources, UntrustedInputs: m.Untrusted}
		if d == domain.DirectionResponse {
			c.Grounding, c.System, c.Query = m.Grounding, m.System, m.Query
		}
		if d == domain.DirectionToolCall {
			c.ProgramArguments = e.programArguments(m, p)
		}
		v, err := e.Inspect.Inspect(ctx, prof, c)
		if err != nil {
			v = domain.Verdict{Action: domain.ActionBlock, Reasons: []string{"inspection error: " + err.Error()}, Fault: "inspection"}
			e.record(ctx, m, proto, d, v)
		}
		if d == domain.DirectionToolCall {
			found, all := e.Inspect.SensitiveText(joined, v)
			p.sensitive, p.sensitiveAll = append(p.sensitive, found...), p.sensitiveAll || all
		}
		e.observe(m.Route, proto, d, v)
		out.Verdicts = append(out.Verdicts, v)
		out.Reasons = append(out.Reasons, v.Reasons...)
		switch v.Action {
		case domain.ActionRedact:
			if !redactSegments(p, idx, joined, v) {
				v.Action = domain.ActionBlock
				out.Reasons = append(out.Reasons, "redaction could not be localized; blocked")
			} else {
				out.Mutated = true
			}
		case domain.ActionBlock:
			if d == domain.DirectionPrompt && e.OnBlockedPrompt != nil {
				e.OnBlockedPrompt(c, v)
			}
		}
		out.Action = domain.Stricter(out.Action, v.Action)
	}
}

// hiddenFirst orders hidden text before the rest.
func hiddenFirst(a, b bool) int {
	switch {
	case a == b:
		return 0
	case a:
		return -1
	}
	return 1
}

// redactSegments masks the spans of fired detections inside the joined text
// and writes each segment back. Returns false if any fired detection has no spans.
func redactSegments(p *parsed, idx []int, joined string, v domain.Verdict) bool {
	fired := map[domain.DetectionID]bool{}
	for _, f := range v.Findings {
		// A finding that is only flagged is not what the redaction is for.
		if f.Action != domain.ActionFlag {
			fired[f.DetectionID] = true
		}
	}
	mask := make([]bool, len(joined))
	for _, d := range v.Detections {
		if !fired[d.ID] {
			continue
		}
		if len(d.Spans) == 0 {
			if len(idx) == 1 && len(v.Redacted) > 0 && p.segments[idx[0]].set != nil {
				p.segments[idx[0]].set(string(v.Redacted))
				return true
			}
			return false
		}
		for _, s := range d.Spans {
			for i := max(0, s.Start); i < min(len(joined), s.End); i++ {
				mask[i] = true
			}
		}
	}
	off := 0
	for _, j := range idx {
		seg := &p.segments[j]
		end := off + len(seg.text)
		var b strings.Builder
		in := false
		for i := off; i < end; i++ {
			if mask[i] {
				if !in {
					b.WriteString("[REDACTED]")
					in = true
				}
				continue
			}
			in = false
			b.WriteByte(joined[i])
		}
		if b.String() != seg.text {
			if seg.set == nil {
				return false
			}
			seg.set(b.String())
		}
		off = end + len(sep)
	}
	return true
}

// programArguments are the arguments the agent's policy says hold a program,
// for every tool the message calls: their arguments are inspected together.
func (e *Engine) programArguments(m Meta, p *parsed) []string {
	pol, ok := e.agentPolicy(m.Agent)
	if !ok {
		return nil
	}
	var out []string
	for _, c := range p.calls {
		out = append(out, app.ProgramArguments(pol, cmp.Or(c.server, m.Peer), c.tool)...)
	}
	return out
}

// authorizeCalls applies AgentPolicy to tool calls (MCP tools/call, LLM tool
// calls in responses, A2A messages).
func (e *Engine) authorizeCalls(ctx context.Context, m Meta, prof domain.Profile, p *parsed, out *Outcome) {
	if e.ToolCalls == nil || len(p.calls) == 0 {
		return
	}
	pol, ok := e.agentPolicy(m.Agent)
	if !ok {
		if e.RequireAgentPolicy && (e.HasAgentPolicies == nil || e.HasAgentPolicies()) {
			// Each call gets its own decision, so the log holds every call
			// that was asked for.
			for i, c := range p.calls {
				v := e.ToolCalls.Unmatched(ctx, prof, domain.ToolCall{RequestID: m.RequestID, Agent: m.Agent, Server: cmp.Or(c.server, m.Peer), Tool: c.tool, Protocol: protocolOf(p.format),
					Session: m.Session, SessionSource: m.SessionSource, UntrustedInputs: m.Untrusted})
				e.observe(m.Route, protocolOf(p.format), domain.DirectionToolCall, v)
				out.Verdicts = append(out.Verdicts, v)
				if i == 0 {
					out.Reasons = append(out.Reasons, v.Reasons...)
				}
				out.Action = domain.ActionBlock
			}
		}
		return
	}
	for _, c := range p.calls {
		server := c.server
		if server == "" {
			server = m.Peer
		}
		call := domain.ToolCall{
			RequestID: m.RequestID, Agent: m.Agent, Server: server, Tool: c.tool, Arguments: c.args, Protocol: protocolOf(p.format), Session: m.Session,
			SessionSource: m.SessionSource, Lineage: m.Lineage, CallID: c.id,
			ArgsInspected: true, Hosted: c.hosted, UntrustedInputs: m.Untrusted,
			Sensitive: p.sensitive, SensitiveAll: p.sensitiveAll,
		}
		if call.Protocol == domain.ProtocolMCP {
			// One exchange carries the call and its result; the id in the body
			// is the client's and may repeat.
			call.CallID = m.RequestID
		}
		v, err := e.ToolCalls.Decide(ctx, prof, pol, call)
		if err != nil {
			v = domain.Verdict{Action: domain.ActionBlock, Reasons: []string{err.Error()}, Fault: "tool-call decision"}
			e.record(ctx, m, protocolOf(p.format), domain.DirectionToolCall, v)
		}
		if v.Action == domain.ActionRequireApproval && v.ApprovalID != "" {
			out.ApprovalIDs = append(out.ApprovalIDs, v.ApprovalID)
		}
		e.observe(m.Route, protocolOf(p.format), domain.DirectionToolCall, v)
		out.Verdicts = append(out.Verdicts, v)
		out.Reasons = append(out.Reasons, v.Reasons...)
		out.Action = domain.Stricter(out.Action, v.Action)
		if v.Action < domain.ActionBlock && v.Action != domain.ActionRequireApproval {
			p.allowed = append(p.allowed, call)
		}
	}
}

// Scan inspects content the Scan API was given (POST /v1/scan) and records
// the verdict in the metrics as Request records the messages it inspects,
// so API traffic counts in the verdict, detection and score metrics too.
// Parts, when the caller sent them, are the strings of one structured value
// (ADR-0072): the scan is still one inspection, recorded and counted once.
func (e *Engine) Scan(ctx context.Context, route string, prof domain.Profile, c domain.Content, parts []string) (domain.Verdict, error) {
	v, err := e.Inspect.InspectParts(ctx, prof, c, parts)
	if err == nil {
		e.observe(route, c.Protocol, c.Direction, v)
	}
	return v, err
}

// ScanToolCall decides a tool call the Scan API was given (POST
// /v1/toolcall) and records the verdict in the metrics as authorizeCalls
// records the calls it finds in traffic.
func (e *Engine) ScanToolCall(ctx context.Context, route string, prof domain.Profile, pol domain.AgentPolicy, call domain.ToolCall) (domain.Verdict, error) {
	v, err := e.ToolCalls.Decide(ctx, prof, pol, call)
	if err == nil {
		e.observe(route, call.Protocol, domain.DirectionToolCall, v)
	}
	return v, err
}

func (e *Engine) observe(route string, proto domain.Protocol, d domain.Direction, v domain.Verdict) {
	if e.Metrics == nil {
		return
	}
	// The route can come from a request header: the label is capped.
	route = domain.CapField(route)
	e.Metrics.Verdicts.WithLabelValues(v.Action.String(), string(d), string(proto), route).Inc()
	e.Metrics.Latency.WithLabelValues(string(d)).Observe(v.Latency.Seconds())
	for _, f := range v.Findings {
		e.Metrics.Detections.WithLabelValues(string(f.DetectionID), string(d)).Inc()
	}
	var cat *domain.Catalog
	if e.Inspect != nil {
		cat = e.Inspect.Catalog
	}
	e.Metrics.observeScores(cat, route, v.Detections)
	for _, n := range v.FailedDetectors {
		e.Metrics.FailedCalls.WithLabelValues(n).Inc()
	}
}

func (e *Engine) recordUsage(route string, p *parsed) {
	if p.usageIn == 0 && p.usageOut == 0 {
		return
	}
	if e.Budget != nil {
		e.Budget.Add(route, p.usageIn+p.usageOut)
	}
	if e.Metrics == nil {
		return
	}
	model := p.model
	if model == "" {
		model = "unknown"
	}
	price := func(m string) (Price, bool) { p, ok := e.Prices[m]; return p, ok }
	if e.PriceFor != nil {
		price = e.PriceFor
	}
	pr, priced := price(model)
	// The model name is the client's: the label is bounded (MaxModelLabels).
	label := e.Metrics.modelLabel(model, priced)
	route = domain.CapField(route) // as in observe
	e.Metrics.Tokens.WithLabelValues(label, "input", route).Add(float64(p.usageIn))
	e.Metrics.Tokens.WithLabelValues(label, "output", route).Add(float64(p.usageOut))
	if priced {
		e.Metrics.CostUSD.WithLabelValues(label, route).Add(pr.cost(p))
	}
}

// cost is what a message's tokens cost in USD. The cache tokens are part of
// the input: a count that says more of them than the input holds (the counts
// of a stream come from several events) prices no token twice.
func (pr Price) cost(p *parsed) float64 {
	at := func(price *float64) float64 {
		if price == nil {
			return pr.In
		}
		return *price
	}
	read := min(p.usageCacheRead, p.usageIn)
	write := min(p.usageCacheWrite, p.usageIn-read)
	return (float64(p.usageIn-read-write)*pr.In + float64(read)*at(pr.CacheRead) +
		float64(write)*at(pr.CacheWrite) + float64(p.usageOut)*pr.Out) / 1000
}

// refuseEncoding blocks a body the guard cannot decode within limits: an
// uninspectable body is never forwarded (T100, SEC-01).
func (e *Engine) refuseEncoding(m Meta, f Format, d domain.Direction, err error) Outcome {
	return e.refuse(m, f, d, DecodeStatus(err), "uninspectable body: "+err.Error())
}

// refuse blocks a body the guard cannot inspect, whatever the failure mode.
func (e *Engine) refuse(m Meta, f Format, d domain.Direction, status int, reason string) Outcome {
	out := Outcome{Format: f, Action: domain.ActionBlock}
	out.Reasons = []string{reason}
	out.Verdicts = []domain.Verdict{{RequestID: m.RequestID, Action: domain.ActionBlock, Reasons: out.Reasons}}
	e.observe(m.Route, protocolOf(f), d, out.Verdicts[0])
	e.record(context.Background(), m, protocolOf(f), d, out.Verdicts[0])
	_, out.Body = blockReply(&parsed{format: f}, &out)
	out.Status = status
	return out
}

// finish renders the final body: block reply, redacted document, or nothing.
func (e *Engine) finish(p *parsed, out *Outcome) {
	switch out.Action {
	case domain.ActionBlock, domain.ActionRequireApproval:
		out.Status, out.Body = blockReply(p, out)
		out.Mutated = false
	case domain.ActionRedact:
		if out.Mutated && p.doc != nil {
			b, err := json.Marshal(p.doc)
			if err != nil {
				out.Action = domain.ActionBlock
				out.Status, out.Body = blockReply(p, out)
				return
			}
			out.Body = b
		} else if out.Mutated && len(p.segments) == 1 {
			out.Body = []byte(p.segments[0].text)
		}
	}
}

func detectionIDs(vs []domain.Verdict) []string {
	seen := map[string]bool{}
	var ids []string
	for _, v := range vs {
		for _, f := range v.Findings {
			if !seen[string(f.DetectionID)] {
				seen[string(f.DetectionID)] = true
				ids = append(ids, string(f.DetectionID))
			}
		}
	}
	sort.Strings(ids)
	return ids
}

// heldBecause names in brackets what held a message: the detections whose own
// action holds, not those that were only flagged beside them, or a detector that
// failed under the failure mode closed. An agent shows this line and little
// else, so the wrong id sends its user to the wrong rule.
func heldBecause(out *Outcome) string {
	var held []domain.Verdict
	failed := false
	for _, v := range out.Verdicts {
		if v.Action != domain.ActionBlock && v.Action != domain.ActionRequireApproval {
			continue
		}
		failed = failed || slices.ContainsFunc(v.Reasons, func(r string) bool { return strings.HasPrefix(r, "detector(s) failed with failure mode closed") })
		v.Findings = slices.DeleteFunc(slices.Clone(v.Findings), func(f domain.Finding) bool {
			// A finding carries the action of the whole verdict; the policy's
			// reasons (policies/rego/cigua/runtime.rego) give each id's own.
			fired := string(f.DetectionID) + " fired (action "
			return slices.Contains(v.Reasons, fired+"flag)") || slices.Contains(v.Reasons, fired+"redact)")
		})
		held = append(held, v)
	}
	ids := detectionIDs(held)
	switch {
	case len(ids) > 0:
	case failed:
		return " (a detector failed or did not answer in time)"
	default:
		ids = detectionIDs(out.Verdicts)
	}
	if len(ids) == 0 {
		return ""
	}
	return " (" + strings.Join(ids, ", ") + ")"
}

func blockReply(p *parsed, out *Outcome) (int, []byte) {
	ids := detectionIDs(out.Verdicts)
	msg := "Blocked by Cigua security policy"
	if out.Action == domain.ActionRequireApproval {
		msg = "Cigua: this action requires human approval"
	}
	msg += heldBecause(out)
	reqID := ""
	if len(out.Verdicts) > 0 {
		reqID = out.Verdicts[0].RequestID
	}
	if p.format == FormatMCP || p.format == FormatA2A {
		rpcErr := func(id any) map[string]any {
			return map[string]any{"jsonrpc": "2.0", "id": id, "error": map[string]any{
				"code": -32001, "message": msg, "data": map[string]any{"detections": ids, "request_id": reqID, "reasons": out.Reasons, "approval_ids": out.ApprovalIDs},
			}}
		}
		var reply any = rpcErr(p.rpcID)
		if p.batch {
			// A blocked batch is refused as a whole: one error per message.
			errs := make([]any, 0, len(p.rpcIDs))
			for _, id := range p.rpcIDs {
				errs = append(errs, rpcErr(id))
			}
			reply = errs
		}
		b, _ := json.Marshal(reply)
		return http.StatusOK, b // JSON-RPC errors travel in a 200 response
	}
	detail := map[string]any{"detections": ids, "request_id": reqID, "action": out.Action.String(), "reasons": out.Reasons, "approval_ids": out.ApprovalIDs}
	var reply any
	switch p.format {
	case FormatAnthropic:
		reply = map[string]any{"type": "error", "error": map[string]any{"type": "permission_error", "message": msg}}
	case FormatBedrockConverse, FormatBedrockInvoke:
		// AWS JSON error: SDKs read message and the __type (or the
		// x-amzn-ErrorType header) as AccessDeniedException.
		reply = map[string]any{"__type": "AccessDeniedException", "message": msg, "cigua": detail}
	case FormatGemini:
		reply = map[string]any{"error": map[string]any{"code": http.StatusForbidden, "message": msg, "status": "PERMISSION_DENIED",
			"details": []any{map[string]any{"@type": "type.googleapis.com/google.rpc.ErrorInfo", "reason": "CIGUA_POLICY_VIOLATION",
				"domain": "cigua.dev", "metadata": map[string]any{"detections": strings.Join(ids, ","), "request_id": reqID}}}}}
	case FormatCohere:
		reply = map[string]any{"message": msg, "cigua": detail}
	default:
		reply = map[string]any{"error": map[string]any{"message": msg, "type": "cigua_policy_violation", "code": "blocked", "cigua": detail}}
	}
	b, _ := json.Marshal(reply)
	return http.StatusForbidden, b
}
