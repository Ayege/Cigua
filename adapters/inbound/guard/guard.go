package guard

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"

	"github.com/thureon/thureon/core/app"
	"github.com/thureon/thureon/core/domain"
)

// Price is the USD price per 1K tokens for a model.
type Price struct{ In, Out float64 }

// Engine applies Thureon inspection to wire-format requests and responses.
type Engine struct {
	Inspect   *app.InspectContent
	ToolCalls *app.DecideToolCall // optional: agent tool-call authorization
	// Profile resolves the SecurityProfile for a route.
	Profile func(route string) domain.Profile
	// AgentPolicy resolves the AgentPolicy for a workload identity.
	AgentPolicy func(agent string) (domain.AgentPolicy, bool)
	// RequireAgentPolicy blocks tool calls from identities without a policy (zero trust).
	RequireAgentPolicy bool
	Prices             map[string]Price
	// PriceFor overrides Prices (used for hot-reloadable configuration).
	PriceFor func(model string) (Price, bool)
	Metrics  *Metrics
	// OnBlockedPrompt receives blocked prompts for the red-team feedback loop
	// (opt-in: payload retention).
	OnBlockedPrompt func(domain.Content, domain.Verdict)
	// Budget enforces per-route tokens-per-minute limits (GatewayPolicy).
	Budget *TokenBudget
	// Approvals implements human-in-the-loop for require_approval decisions.
	Approvals *app.ApproveToolCalls
	// Decode bounds Content-Encoding decompression (zero value: defaults).
	Decode DecodeLimits
}

// Meta describes one exchange.
type Meta struct {
	RequestID string
	Path      string
	Route     string
	Agent     string // SPIFFE id of the caller
	Peer      string // A2A target agent identity or MCP server name
	Grounding []byte // reference context for grounding checks
	// RequestEncoding and ResponseEncoding are the Content-Encoding header
	// values; non-identity bodies are decoded before inspection.
	RequestEncoding, ResponseEncoding string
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
	// ApprovalIDs are pending approvals a human must decide (require_approval).
	ApprovalIDs []string
	// Decoded reports that the body arrived Content-Encoded and was decoded
	// for inspection. When Mutated is also set, Body is identity-encoded and
	// the caller must drop the Content-Encoding header.
	Decoded bool
}

func (e *Engine) profile(route string) domain.Profile {
	if e.Profile != nil {
		return e.Profile(route)
	}
	return domain.DefaultProfile()
}

// Request inspects a request body.
func (e *Engine) Request(ctx context.Context, m Meta, body []byte) Outcome {
	body, decoded, derr := Decode(m.RequestEncoding, body, e.Decode)
	if derr != nil {
		return e.refuseEncoding(m, DetectFormat(m.Path, nil), domain.DirectionPrompt, derr)
	}
	f := DetectFormat(m.Path, body)
	out := Outcome{Format: f, Decoded: decoded}
	p, err := parseRequest(f, body)
	if err != nil {
		p = &parsed{format: FormatText, segments: []segment{{dir: domain.DirectionPrompt, text: string(body)}}}
		out.Reasons = append(out.Reasons, "unparseable "+string(f)+" body inspected as text")
	}
	out.Model, out.Stream = p.model, p.stream
	prof := e.profile(m.Route)
	if e.Budget != nil && !e.Budget.Allow(m.Route) {
		out.Action, out.Status = domain.ActionBlock, http.StatusTooManyRequests
		out.Reasons = append(out.Reasons, "token budget exceeded for route "+m.Route)
		b, _ := json.Marshal(map[string]any{"error": map[string]any{"message": "Thureon: token budget exceeded", "type": "rate_limit_exceeded", "code": "token_budget"}})
		out.Body = b
		return out
	}
	e.inspect(ctx, m, prof, p, protocolOf(f), &out)
	if out.Action != domain.ActionBlock {
		e.authorizeCalls(ctx, m, prof, p, &out)
	}
	var prompt []string
	for _, s := range p.segments {
		if s.dir == domain.DirectionPrompt {
			prompt = append(prompt, s.text)
		}
	}
	out.Prompt = []byte(strings.Join(prompt, "\n\n"))
	e.finish(p, &out)
	return out
}

// Response inspects a response body for a request of format reqFormat.
func (e *Engine) Response(ctx context.Context, m Meta, reqFormat Format, contentType string, body []byte) Outcome {
	body, decoded, derr := Decode(m.ResponseEncoding, body, e.Decode)
	if derr != nil {
		return e.refuseEncoding(m, reqFormat, domain.DirectionResponse, derr)
	}
	out := Outcome{Format: reqFormat, Decoded: decoded}
	var p *parsed
	if strings.Contains(contentType, "text/event-stream") {
		text, model, in, outTok := sseText(body)
		p = &parsed{format: FormatText, model: model, usageIn: in, usageOut: outTok, stream: true,
			segments: []segment{{dir: domain.DirectionResponse, text: text}}}
		out.Stream = true
	} else {
		var err error
		if p, err = parseResponse(reqFormat, body); err != nil {
			p = &parsed{format: FormatText, segments: []segment{{dir: domain.DirectionResponse, text: string(body)}}}
		}
	}
	out.Model = p.model
	e.recordUsage(m.Route, p)
	prof := e.profile(m.Route)
	e.inspect(ctx, m, prof, p, protocolOf(reqFormat), &out)
	if out.Action != domain.ActionBlock {
		e.authorizeCalls(ctx, m, prof, p, &out)
	}
	if p.stream && out.Action == domain.ActionRedact {
		// Cannot rewrite a reassembled stream faithfully: block instead.
		out.Action = domain.ActionBlock
		out.Reasons = append(out.Reasons, "redaction of streamed responses is not supported; blocked")
	}
	e.finish(p, &out)
	return out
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

const sep = "\n\n"

// inspect runs InspectContent once per direction over the joined segments.
func (e *Engine) inspect(ctx context.Context, m Meta, prof domain.Profile, p *parsed, proto domain.Protocol, out *Outcome) {
	// Group by direction and role: trusted system instructions are inspected
	// separately (role=system) so user-input classifiers do not run on them.
	groups := map[string][]int{}
	for i, s := range p.segments {
		k := string(s.dir) + "|" + s.role
		groups[k] = append(groups[k], i)
	}
	keys := make([]string, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, key := range keys {
		ds, role, _ := strings.Cut(key, "|")
		d := domain.Direction(ds)
		idx := groups[key]
		texts := make([]string, len(idx))
		for i, j := range idx {
			texts[i] = p.segments[j].text
		}
		joined := strings.Join(texts, sep)
		attrs := map[string]string{"route": m.Route, "model": p.model, "spiffe_id": m.Agent, "format": string(p.format)}
		if role != "" {
			attrs["role"] = role
		}
		if len(prof.BlockedTopics) > 0 {
			attrs["blocked_topics"] = strings.Join(prof.BlockedTopics, ",")
		}
		if len(prof.AllowedTopics) > 0 {
			attrs["allowed_topics"] = strings.Join(prof.AllowedTopics, ",")
		}
		if len(prof.AllowedRenderDomains) > 0 {
			attrs[app.AttrAllowedRenderDomains] = strings.Join(prof.AllowedRenderDomains, ",")
		}
		c := domain.Content{RequestID: m.RequestID, Direction: d, Protocol: proto, Body: []byte(joined), Attributes: attrs}
		if d == domain.DirectionResponse {
			c.Grounding = m.Grounding
		}
		v, err := e.Inspect.Inspect(ctx, prof, c)
		if err != nil {
			v = domain.Verdict{Action: domain.ActionBlock, Reasons: []string{"inspection error: " + err.Error()}}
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

// redactSegments masks the spans of fired detections inside the joined text
// and writes each segment back. Returns false if any fired detection has no spans.
func redactSegments(p *parsed, idx []int, joined string, v domain.Verdict) bool {
	fired := map[domain.DetectionID]bool{}
	for _, f := range v.Findings {
		fired[f.DetectionID] = true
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

// authorizeCalls applies AgentPolicy to tool calls (MCP tools/call, LLM tool
// calls in responses, A2A messages).
func (e *Engine) authorizeCalls(ctx context.Context, m Meta, prof domain.Profile, p *parsed, out *Outcome) {
	if e.ToolCalls == nil || len(p.calls) == 0 {
		return
	}
	pol, ok := domain.AgentPolicy{}, false
	if e.AgentPolicy != nil {
		pol, ok = e.AgentPolicy(m.Agent)
	}
	if !ok {
		if e.RequireAgentPolicy {
			out.Action = domain.ActionBlock
			out.Reasons = append(out.Reasons, fmt.Sprintf("no AgentPolicy for identity %q (zero trust)", m.Agent))
		}
		return
	}
	for _, c := range p.calls {
		server := c.server
		if server == "" {
			server = m.Peer
		}
		call := domain.ToolCall{
			RequestID: m.RequestID, Agent: m.Agent, Server: server, Tool: c.tool, Arguments: c.args, Protocol: protocolOf(p.format),
		}
		v, err := e.ToolCalls.Decide(ctx, prof, pol, call)
		if err != nil {
			v = domain.Verdict{Action: domain.ActionBlock, Reasons: []string{err.Error()}}
		}
		if v.Action == domain.ActionRequireApproval && e.Approvals != nil {
			if ok, id, err := e.Approvals.Consume(ctx, call); err == nil && ok {
				v.Action = domain.ActionAllow
				v.Reasons = append(v.Reasons, "approved by a human (approval "+id+")")
			} else if a, err := e.Approvals.Request(ctx, call, strings.Join(v.Reasons, "; ")); err == nil {
				out.ApprovalIDs = append(out.ApprovalIDs, a.ID)
				v.Reasons = append(v.Reasons, "pending human approval "+a.ID)
			}
		}
		e.observe(m.Route, protocolOf(p.format), domain.DirectionToolCall, v)
		out.Verdicts = append(out.Verdicts, v)
		out.Reasons = append(out.Reasons, v.Reasons...)
		out.Action = domain.Stricter(out.Action, v.Action)
	}
}

func (e *Engine) observe(route string, proto domain.Protocol, d domain.Direction, v domain.Verdict) {
	if e.Metrics == nil {
		return
	}
	e.Metrics.Verdicts.WithLabelValues(v.Action.String(), string(d), string(proto), route).Inc()
	e.Metrics.Latency.WithLabelValues(string(d)).Observe(v.Latency.Seconds())
	for _, f := range v.Findings {
		e.Metrics.Detections.WithLabelValues(string(f.DetectionID), string(d)).Inc()
	}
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
	e.Metrics.Tokens.WithLabelValues(model, "input", route).Add(float64(p.usageIn))
	e.Metrics.Tokens.WithLabelValues(model, "output", route).Add(float64(p.usageOut))
	price := func(m string) (Price, bool) { p, ok := e.Prices[m]; return p, ok }
	if e.PriceFor != nil {
		price = e.PriceFor
	}
	if pr, ok := price(model); ok {
		e.Metrics.CostUSD.WithLabelValues(model, route).Add(float64(p.usageIn)/1000*pr.In + float64(p.usageOut)/1000*pr.Out)
	}
}

// refuseEncoding blocks a body the guard cannot decode within limits: an
// uninspectable body is never forwarded (T100, SEC-01).
func (e *Engine) refuseEncoding(m Meta, f Format, d domain.Direction, err error) Outcome {
	out := Outcome{Format: f, Action: domain.ActionBlock}
	out.Reasons = []string{"uninspectable body: " + err.Error()}
	out.Verdicts = []domain.Verdict{{RequestID: m.RequestID, Action: domain.ActionBlock, Reasons: out.Reasons}}
	e.observe(m.Route, protocolOf(f), d, out.Verdicts[0])
	_, out.Body = blockReply(&parsed{format: f}, &out)
	out.Status = DecodeStatus(err)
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

func blockReply(p *parsed, out *Outcome) (int, []byte) {
	ids := detectionIDs(out.Verdicts)
	msg := "Blocked by Thureon security policy"
	if out.Action == domain.ActionRequireApproval {
		msg = "Thureon: this action requires human approval"
	}
	if len(ids) > 0 {
		msg += " (" + strings.Join(ids, ", ") + ")"
	}
	reqID := ""
	if len(out.Verdicts) > 0 {
		reqID = out.Verdicts[0].RequestID
	}
	if p.format == FormatMCP || p.format == FormatA2A {
		b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": p.rpcID, "error": map[string]any{
			"code": -32001, "message": msg, "data": map[string]any{"detections": ids, "request_id": reqID, "reasons": out.Reasons, "approval_ids": out.ApprovalIDs},
		}})
		return http.StatusOK, b // JSON-RPC errors travel in a 200 response
	}
	if p.format == FormatAnthropic {
		b, _ := json.Marshal(map[string]any{"type": "error", "error": map[string]any{
			"type": "permission_error", "message": msg}})
		return http.StatusForbidden, b
	}
	b, _ := json.Marshal(map[string]any{"error": map[string]any{
		"message": msg, "type": "thureon_policy_violation", "code": "blocked",
		"thureon": map[string]any{"detections": ids, "request_id": reqID, "action": out.Action.String(), "reasons": out.Reasons, "approval_ids": out.ApprovalIDs},
	}})
	return http.StatusForbidden, b
}
