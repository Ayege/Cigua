// Package httpapi is the Scan API: the API-intercept mode of the runtime
// guard for applications and SDKs that call Cigua explicitly.
//
//	POST /v1/scan          {content, direction, protocol, grounding_context, attributes, route}
//	POST /v1/scan/message  {path, body, direction: request|response, content_type, route, agent}
//	POST /v1/toolcall      {agent, server, tool, arguments, route}
//	GET  /healthz
//	GET  /readyz           ready, or 503 not_ready with a reason code (draining)
//	GET  /v1/status        how the guard is deployed (query and approver keys; ADR-0074)
package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/ayege/cigua/adapters/inbound/guard"
	"github.com/ayege/cigua/adapters/present/activity"
	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
	"github.com/ayege/cigua/internal/httpjson"
)

// API serves the Scan API.
type API struct {
	Engine *guard.Engine
	IDs    ports.IDGen
	// APIKeys are bearer tokens (legacy form of Principals).
	APIKeys []string
	// Principals are the authenticated callers (ParsePrincipals). With none
	// configured the API is anonymous unless Locked.
	Principals []Principal
	// Locked refuses every call when no key is configured. The guard sets it
	// when the API listens beyond loopback, so an unauthenticated Scan API
	// is never reachable from the network by default.
	Locked bool
	// MaxBody bounds a call's body (maxBody). Zero: room for a message at
	// the larger of the guard's request and reply limits.
	MaxBody int64
	// Audit records grants, quarantines and approvals (Phase 20 audit log).
	// When set, a change that cannot be audited is refused.
	Audit func(ctx context.Context, rec domain.AuditRecord) error
	// Query serves search over stored findings and decisions (ADR-0028).
	// Optional; with a nil Engine the API serves only these routes (worker).
	Query *QueryAPI
	// Status reports how the guard is deployed (GET /v1/status, ADR-0074),
	// to query and approver keys only. Served with the engine's routes,
	// whether or not a store is attached. Nil: not served.
	Status func() DeploymentStatus
	// ApprovalsOnly serves the approval routes, and the search routes when
	// Query is set, and nothing else: the local guard's second listener,
	// whose callers never scan or act for an agent.
	ApprovalsOnly bool
	// Draining is closed when the process starts to drain (SIGTERM, the
	// context pluginserve.Drain's Serve ends on): from then on GET /readyz
	// answers 503 "not_ready" with reason "draining", while calls are
	// still answered for the drain delay. Nil: never.
	Draining <-chan struct{}
}

// route is one registered pattern ("METHOD /path") and its handler.
type route struct {
	pattern string
	handler http.HandlerFunc
}

// routes collects what Handler registers, so the OpenAPI drift test
// (TestOpenAPIMatchesRoutes) reads the same table the mux is built from.
type routes []route

func (rs *routes) add(pattern string, h http.HandlerFunc) {
	*rs = append(*rs, route{pattern, h})
}

// routes returns the routes this API serves with its configuration.
func (a *API) routes() routes {
	var rs routes
	rs.add("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) })
	rs.add("GET /readyz", a.readyz)
	if a.ApprovalsOnly {
		if a.Query != nil {
			a.Query.register(&rs, a.queryAuth)
		}
		a.approvalRoutes(&rs)
		return rs
	}
	if a.Query != nil {
		a.Query.register(&rs, a.queryAuth)
		a.registerAlerts(&rs)
		a.registerFeedback(&rs)
	}
	if a.Engine == nil {
		return rs
	}
	if a.Status != nil {
		rs.add("GET /v1/status", a.statusAuth(a.status))
	}
	rs.add("POST /v1/scan", a.agentAuth(a.scan))
	rs.add("POST /v1/scan/message", a.agentAuth(a.message))
	rs.add("POST /v1/toolcall", a.agentAuth(a.toolcall))
	rs.add("POST /v1/plans", a.auth(a.submitPlan))
	rs.add("POST /v1/grants", a.auth(a.createGrant))
	rs.add("POST /v1/quarantine", a.auth(a.quarantine))
	rs.add("DELETE /v1/quarantine", a.auth(a.release))
	rs.add("GET /v1/quarantine", a.auth(a.listQuarantines))
	a.approvalRoutes(&rs)
	return rs
}

func (a *API) approvalRoutes(rs *routes) {
	rs.add("GET /v1/approvals", a.auth(a.listApprovals))
	rs.add("GET /v1/approvals/{id}", a.auth(a.getApproval))
	rs.add("POST /v1/approvals/{id}/{decision}", a.auth(a.decideApproval))
}

// Handler returns the HTTP handler.
func (a *API) Handler() http.Handler {
	mux := http.NewServeMux()
	for _, r := range a.routes() {
		mux.HandleFunc(r.pattern, r.handler)
	}
	return mux
}

// authenticated resolves the caller; it answers 401 and returns false when
// keys are configured and the request has none, or the API is locked.
func (a *API) authenticated(w http.ResponseWriter, r *http.Request) (*http.Request, bool) {
	if len(a.principals()) > 0 {
		p, ok := a.authenticate(r)
		if !ok {
			httpjson.Write(w, http.StatusUnauthorized, map[string]any{"error": "invalid or missing API key"})
			return r, false
		}
		return withPrincipal(r, p), true
	}
	if a.Locked {
		httpjson.Write(w, http.StatusUnauthorized, map[string]any{"error": "the Scan API is locked: no API key is configured (set CIGUA_API_KEYS)"})
		return r, false
	}
	return r, true
}

// queryAuth admits query and approver keys to the search routes; agents'
// application keys may not read what is watched (T151).
func (a *API) queryAuth(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		r, ok := a.authenticated(w, r)
		if !ok {
			return
		}
		if p, has := principalOf(r); has && !p.Query && !p.Approver {
			httpjson.Write(w, http.StatusForbidden, map[string]any{"error": "search needs a query key (CIGUA_QUERY_KEYS) or an approver key"})
			return
		}
		h(w, r)
	}
}

// agentAuth admits callers that act as an agent: application keys, and the
// keyless local API. Approver keys decide approvals, grants and quarantines;
// they never scan or make tool calls, so the rights of the principal kinds
// stay disjoint (security-critical code §3) and a human's key cannot drive an
// agent's calls or record content in its flow state.
func (a *API) agentAuth(h http.HandlerFunc) http.HandlerFunc {
	return a.auth(func(w http.ResponseWriter, r *http.Request) {
		if p, has := principalOf(r); has && p.Approver {
			httpjson.Write(w, http.StatusForbidden, map[string]any{"error": "approver keys decide approvals, grants and quarantines; they cannot scan or act for an agent"})
			return
		}
		h(w, r)
	})
}

// envelopeBytes is the room a call's body has besides the message it scans.
// It is not sized for escapes: a message sent as a JSON string counts them
// (up to 6 bytes for one, \u0000), and room for that would let every call
// hold six times the guard's limit in memory (T252). A JSON message sent as
// JSON counts as many bytes as inline, and one refused for its size is a
// 413, which the SDKs raise whatever their fail_open.
const envelopeBytes = 1 << 20

// noEngineMaxBody bounds a call to an API with no engine (the worker's
// query API), which scans no message, so the guard's request limit does
// not apply to it.
const noEngineMaxBody = 8 << 20

// maxBody is the largest body a call may send: MaxBody, or the larger of
// the guard's request and reply limits plus room for the call's other
// fields, so a message the guard would inspect inline can be scanned here
// too, or noEngineMaxBody.
func (a *API) maxBody() int64 {
	switch {
	case a.MaxBody > 0:
		return a.MaxBody
	case a.Engine != nil:
		return max(a.Engine.MaxRequest(), a.Engine.MaxReply()) + envelopeBytes
	}
	return noEngineMaxBody
}

func (a *API) auth(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		r, ok := a.authenticated(w, r)
		if !ok {
			return
		}
		if p, has := principalOf(r); has && p.Query {
			httpjson.Write(w, http.StatusForbidden, map[string]any{"error": "query keys are read-only: they can only search"})
			return
		}
		max := a.maxBody()
		r.Body = http.MaxBytesReader(w, r.Body, max)
		if ce := r.Header.Get("Content-Encoding"); ce != "" {
			// Compressed API requests are decoded with the guard's limits,
			// up to the same body size; anything else is refused rather
			// than parsed blind (T100).
			raw, err := io.ReadAll(r.Body)
			if err != nil {
				httpjson.Write(w, http.StatusRequestEntityTooLarge, map[string]any{"error": "request body too large or unreadable"})
				return
			}
			var lim guard.DecodeLimits
			if a.Engine != nil {
				lim = a.Engine.Decode
			}
			lim.MaxBytes = max
			dec, _, err := guard.Decode(ce, raw, lim)
			if err != nil {
				httpjson.Write(w, guard.DecodeStatus(err), map[string]any{"error": err.Error()})
				return
			}
			r.Body = io.NopCloser(bytes.NewReader(dec))
			r.Header.Del("Content-Encoding")
		}
		h(w, r)
	}
}

type scanReq struct {
	Content    string            `json:"content"`
	Direction  string            `json:"direction"`
	Protocol   string            `json:"protocol"`
	Grounding  string            `json:"grounding_context"`
	Attributes map[string]string `json:"attributes"`
	Route      string            `json:"route"`
	RequestID  string            `json:"request_id"`
	// Parts are the strings of one structured value, content joined
	// (app.InspectParts, ADR-0072).
	Parts []string `json:"parts"`
}

func (a *API) scan(w http.ResponseWriter, r *http.Request) {
	var in scanReq
	if !readJSON(w, json.NewDecoder(r.Body), &in) {
		return
	}
	if in.Parts != nil && strings.Join(in.Parts, app.PartSeparator) != in.Content {
		httpjson.Write(w, http.StatusBadRequest, map[string]any{"error": "content must be the parts joined by two newlines"})
		return
	}
	// Every detector call carries the attributes.
	if n := attributeBytes(in.Attributes); n > app.AttributeBytes {
		httpjson.Write(w, http.StatusBadRequest, map[string]any{"error": fmt.Sprintf("attributes of %d bytes, names and values; at most %d", n, app.AttributeBytes)})
		return
	}
	undirected := in.Direction == ""
	if undirected {
		in.Direction = string(domain.DirectionPrompt)
	}
	dir, err := domain.ParseDirection(in.Direction)
	if err != nil {
		refuse(w, err)
		return
	}
	if in.Protocol == "" {
		in.Protocol = string(domain.ProtocolLLMChat)
	}
	proto, err := domain.ParseProtocol(in.Protocol)
	if err != nil {
		refuse(w, err)
		return
	}
	if in.RequestID == "" {
		in.RequestID = a.IDs.NewID()
	}
	prof := a.Engine.Route(in.Route).Profile
	// Profile-owned attributes (topics, exfiltration allowlist) and the
	// provenance label are applied by InspectContent.
	attrs := make(map[string]string, len(in.Attributes)+1)
	for k, v := range in.Attributes {
		attrs[k] = v
	}
	if undirected && attrs[app.AttrProvenance] == "" {
		// PROMPT says that the user wrote the text; a caller that names no
		// direction did not say who did (ADR-0088).
		attrs[app.AttrProvenance] = guard.PromptOrigin("unknown")
	}
	// The scan records untrusted values in the agent's session (ADR-0016),
	// so a key may only scan as an agent it may act for.
	if agent := actingAgent(r, attrs[app.AttrAgent]); agent != "" {
		attrs[app.AttrAgent] = agent
		if refuseActingFor(w, r, agent) {
			return
		}
		if q, ok := a.Engine.Quarantine.Get(agent); ok {
			writeBlocked(w, in.RequestID, q.BlockReason())
			return
		}
	}
	// The session attribute is the caller's choice; the recorded session is
	// the resolved one, and so is its source (a caller cannot set it).
	sess, ok := a.session(w, r, attrs[app.AttrAgent], app.SessionSources{Client: attrs[app.AttrSession]})
	if !ok {
		return
	}
	setAttr(attrs, app.AttrSession, sess.ID)
	setAttr(attrs, app.AttrSessionSource, string(sess.Origin))
	if in.Route != "" {
		// The route chose the profile; decision events and findings carry it
		// (shadow disagreements, the route column of saved views).
		attrs["route"] = in.Route
	}
	start := time.Now()
	v, err := a.Engine.Scan(r.Context(), in.Route, prof, domain.Content{
		RequestID: in.RequestID, Direction: dir, Protocol: proto,
		Body: []byte(in.Content), Grounding: []byte(in.Grounding), Attributes: attrs,
	}, in.Parts)
	if err != nil {
		httpjson.Write(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	out := verdictJSON(v, time.Since(start))
	if in.Parts != nil && !v.Action.Passes() {
		out["parts"] = nonNil(v.Parts) // [] says no part could be singled out
	}
	httpjson.Write(w, http.StatusOK, out)
}

type messageReq struct {
	Path        string          `json:"path"`
	Body        json.RawMessage `json:"body"`
	Direction   string          `json:"direction"` // request | response
	ContentType string          `json:"content_type"`
	Route       string          `json:"route"`
	Agent       string          `json:"agent"`
	Peer        string          `json:"peer"`
	Session     string          `json:"session"`
	// System is the request's system prompt, for the prompt-leak rule when
	// a response is scanned on its own.
	System string `json:"system"`
	// Model is the request's model, for a response scanned on its own: its
	// encrypted reasoning items are bound to it. Default: the model
	// the response names.
	Model string `json:"model"`
	// PromptOrigin is what guard.PromptOriginHeader says through a gateway.
	PromptOrigin string `json:"prompt_origin"`
}

func (a *API) message(w http.ResponseWriter, r *http.Request) {
	var in messageReq
	if !readJSON(w, json.NewDecoder(r.Body), &in) {
		return
	}
	if in.Direction != "" && in.Direction != "request" && in.Direction != "response" {
		refuse(w, domain.Refusal(domain.ErrInvalid, "unknown direction %q: request or response", in.Direction))
		return
	}
	body := []byte(in.Body)
	var s string
	if json.Unmarshal(body, &s) == nil { // body given as a JSON string
		body = []byte(s)
	}
	in.Agent = actingAgent(r, in.Agent) // as /v1/scan does
	if refuseActingFor(w, r, in.Agent) {
		return
	}
	sess, ok := a.session(w, r, in.Agent, app.SessionSources{Client: in.Session})
	if !ok || (sess.ParentAgent != "" && sess.ParentAgent != in.Agent && refuseActingFor(w, r, sess.ParentAgent)) {
		return
	}
	m := guard.Meta{RequestID: a.IDs.NewID(), Path: in.Path, Route: in.Route, Agent: in.Agent, Peer: in.Peer,
		System: []byte(in.System), Model: in.Model, PromptOrigin: guard.PromptOrigin(in.PromptOrigin)}
	m.SetSession(sess)
	var out guard.Outcome
	if in.Direction == "response" {
		out = a.Engine.Reply(r.Context(), m, in.ContentType, body) // no request to take the format from
	} else {
		m.ContentType = in.ContentType // a form is split as its upstream reads it
		out = a.Engine.Request(r.Context(), m, body)
	}
	resp := map[string]any{"action": out.Action.String(), "reasons": nonNil(out.Reasons), "format": out.Format, "request_id": m.RequestID}
	vs := make([]any, 0, len(out.Verdicts))
	for _, v := range out.Verdicts {
		vs = append(vs, verdictJSON(v, v.Latency))
	}
	resp["verdicts"] = vs
	if out.Mutated || out.Action == domain.ActionBlock {
		resp["body"] = string(out.Body)
	}
	httpjson.Write(w, http.StatusOK, resp)
}

type toolReq struct {
	Agent     string         `json:"agent"`
	Server    string         `json:"server"`
	Tool      string         `json:"tool"`
	Arguments map[string]any `json:"arguments"`
	Route     string         `json:"route"`
	Protocol  string         `json:"protocol"`
	Session   string         `json:"session"`
	// ParentSession (and ParentAgent, default the agent itself) name the
	// task that started this one: its flow state counts for this call where
	// app.SessionIdentity.Resolve accepts it (a signed claim's act takes
	// its place). The key must be allowed to act for the parent agent
	// too.
	ParentAgent   string `json:"parent_agent"`
	ParentSession string `json:"parent_session"`
}

func (a *API) toolcall(w http.ResponseWriter, r *http.Request) {
	var in toolReq
	dec := json.NewDecoder(r.Body)
	dec.UseNumber() // as the guard decodes calls: same digits, same approval hash
	if !readJSON(w, dec, &in) {
		return
	}
	if a.Engine.ToolCalls == nil || a.Engine.AgentPolicy == nil {
		httpjson.Write(w, http.StatusNotImplemented, map[string]any{"error": "agent policies are not configured"})
		return
	}
	if in.Protocol == "" {
		in.Protocol = string(domain.ProtocolMCP)
	}
	proto, err := domain.ParseProtocol(in.Protocol)
	if err != nil {
		refuse(w, err)
		return
	}
	in.Agent = actingAgent(r, in.Agent) // as /v1/scan does
	if refuseActingFor(w, r, in.Agent) {
		return
	}
	if in.ParentAgent != "" && (in.ParentSession == "" || refuseActingFor(w, r, in.ParentAgent)) {
		if in.ParentSession == "" {
			httpjson.Write(w, http.StatusBadRequest, map[string]any{"error": "parent_agent needs parent_session"})
		}
		return
	}
	requestID := a.IDs.NewID()
	if q, ok := a.Engine.Quarantine.Get(in.Agent); ok {
		writeBlocked(w, requestID, q.BlockReason())
		return
	}
	pol, ok := a.Engine.AgentPolicy(in.Agent)
	if !ok {
		writeBlocked(w, requestID, "no AgentPolicy for "+in.Agent)
		return
	}
	sess, ok := a.session(w, r, in.Agent, app.SessionSources{Client: in.Session, ParentClient: in.ParentSession, ParentAgentClient: in.ParentAgent})
	if !ok || (sess.ParentAgent != "" && sess.ParentAgent != in.Agent && refuseActingFor(w, r, sess.ParentAgent)) {
		return
	}
	prof := a.Engine.Route(in.Route).Profile
	start := time.Now()
	v, err := a.Engine.ScanToolCall(r.Context(), in.Route, prof, pol, domain.ToolCall{
		RequestID: requestID, Agent: in.Agent, Server: in.Server, Tool: in.Tool, Arguments: in.Arguments, Protocol: proto, Session: sess.ID,
		SessionSource: sess.Origin, Lineage: sess.Lineage,
	})
	if err != nil {
		httpjson.Write(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	httpjson.Write(w, http.StatusOK, verdictJSON(v, time.Since(start)))
}

// session resolves the session of a call by agent (ADR-0044): a session
// claim in X-Cigua-Session-Claim, then the key's task binding. in holds
// what the caller named in the body (session, parent): the session counts
// only under its AgentPolicy's sessionSource: client, the parent as
// app.SessionIdentity.Resolve says. A refused claim or id answers
// 403 and returns false.
func (a *API) session(w http.ResponseWriter, r *http.Request, agent string, in app.SessionSources) (app.Session, bool) {
	p, _ := principalOf(r)
	in.Claim, in.Task = r.Header.Get(guard.SessionClaimHeader), p.Task
	s, err := a.Engine.Session(agent, in)
	if err != nil {
		httpjson.Write(w, http.StatusForbidden, map[string]any{"error": err.Error()})
		return app.Session{}, false
	}
	return s, true
}

// attributeBytes is the size of attrs, names and values.
func attributeBytes(attrs map[string]string) int {
	n := 0
	for k, v := range attrs {
		n += len(k) + len(v)
	}
	return n
}

// setAttr sets an attribute, or removes it for an empty value.
func setAttr(attrs map[string]string, k, v string) {
	if v == "" {
		delete(attrs, k)
		return
	}
	attrs[k] = v
}

// agentScope is the identity pattern the caller's key is bound to ("" for
// any agent).
func agentScope(r *http.Request) string {
	p, _ := principalOf(r)
	return p.Agents
}

func (a *API) listApprovals(w http.ResponseWriter, r *http.Request) {
	if a.Engine.Approvals == nil {
		httpjson.Write(w, http.StatusNotImplemented, map[string]any{"error": "approvals are not enabled"})
		return
	}
	st := domain.ApprovalStatus(r.URL.Query().Get("status"))
	// A key bound to an identity pattern lists only those agents' approvals.
	as, err := a.Engine.Approvals.List(r.Context(), st, agentScope(r))
	if err != nil {
		writeUnavailable(w, err)
		return
	}
	out := make([]any, 0, len(as))
	for _, x := range as {
		out = append(out, approvalJSON(x))
	}
	httpjson.Write(w, http.StatusOK, map[string]any{"approvals": out})
}

// getApproval answers one approval with its state now, so a caller can wait
// for a decision without listing every approval. A key bound to an identity
// pattern gets 404 for another agent's approval.
func (a *API) getApproval(w http.ResponseWriter, r *http.Request) {
	if a.Engine.Approvals == nil {
		httpjson.Write(w, http.StatusNotImplemented, map[string]any{"error": "approvals are not enabled"})
		return
	}
	x, err := a.Engine.Approvals.Get(r.Context(), agentScope(r), r.PathValue("id"))
	if err != nil {
		refuse(w, err)
		return
	}
	httpjson.Write(w, http.StatusOK, approvalJSON(x))
}

func (a *API) decideApproval(w http.ResponseWriter, r *http.Request) {
	if a.Engine.Approvals == nil {
		httpjson.Write(w, http.StatusNotImplemented, map[string]any{"error": "approvals are not enabled"})
		return
	}
	d := r.PathValue("decision")
	if d != "approve" && d != "deny" {
		httpjson.Write(w, http.StatusBadRequest, map[string]any{"error": "decision must be approve or deny"})
		return
	}
	var in struct {
		Reason string `json:"reason"`
		// DecidedBy is the person behind the key, on the key holder's word.
		DecidedBy string `json:"decided_by"`
	}
	// The body is optional (an approval needs no reason); a body that is
	// there must decode.
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil && !errors.Is(err, io.EOF) {
		refuseBody(w, err)
		return
	}
	// The approver is the authenticated principal, never a header the caller
	// writes. Only approver keys may decide; an application key (which the
	// agent itself may hold) cannot approve the agent's own action (T15).
	approver, ok := a.approver(w, r)
	if !ok {
		return
	}
	id, scope, approve := r.PathValue("id"), agentScope(r), d == "approve"
	if _, err := a.Engine.Approvals.Decidable(r.Context(), scope, id, approve, approver, in.Reason); err != nil {
		refuse(w, err)
		return
	}
	detail := map[string]string{"reason": in.Reason}
	person := app.PersonName(in.DecidedBy)
	if person != "" {
		detail["decided_by"] = person
	}
	var x domain.Approval
	if !a.audited(w, r, approver, "approval."+d, id, detail, func() (err error) {
		x, err = a.Engine.Approvals.DecideWithin(r.Context(), scope, id, approve, approver, in.Reason, app.OnBehalfOf(person))
		return err
	}) {
		return
	}
	httpjson.Write(w, http.StatusOK, approvalJSON(x))
}

func approvalJSON(x domain.Approval) map[string]any {
	args := x.ShownArguments()
	if args == nil {
		args = map[string]any{}
	}
	m := map[string]any{"id": x.ID, "status": x.Status, "agent": x.Agent, "server": x.Server, "tool": x.Tool,
		"arguments": args, "reason": x.ShownText(x.Reason), "approver": x.Approver, "created": x.Created, "expires_at": x.ExpiresAt}
	if !x.Decided.IsZero() {
		m["decided"] = x.Decided
	}
	if x.Session != "" {
		m["session"] = x.Session
	}
	if x.DecidedBy != "" {
		m["decided_by"] = x.DecidedBy
	}
	// explanation is why the call was held, in words; held the facts it was
	// written from, which a client renders it from again.
	m["explanation"] = activity.Hold(x)
	if x.Held != nil {
		m["held"] = x.Held
	}
	return m
}

func verdictJSON(v domain.Verdict, d time.Duration) map[string]any {
	dets := make([]any, 0, len(v.Detections))
	for _, x := range v.Detections {
		dets = append(dets, map[string]any{"id": x.ID, "score": x.Score, "detector": x.Detector, "message": x.Message})
	}
	fired := make([]string, 0, len(v.Findings))
	for _, f := range v.Findings {
		fired = append(fired, string(f.DetectionID))
	}
	out := map[string]any{
		"request_id": v.RequestID, "action": v.Action.String(), "fired": fired, "detections": dets,
		"reasons": nonNil(v.Reasons), "failed_detectors": nonNil(v.FailedDetectors), "decision_id": v.DecisionID,
		"profile": v.Profile, "latency_ms": float64(d.Microseconds()) / 1000,
	}
	if len(v.Redacted) > 0 {
		out["redacted"] = string(v.Redacted)
	}
	if v.Control != "" {
		out["control"] = v.Control // ADR-0018: which kind of control decided
	}
	if v.ApprovalID != "" {
		out["approval_id"] = v.ApprovalID // used (allow) or pending (require_approval)
	}
	if v.Uninspected {
		out["uninspected"] = true // nothing read the part; see domain.Verdict
	}
	if len(v.Coverage) > 0 {
		cov := map[string]any{}
		for id, q := range v.Coverage {
			m := map[string]any{"detector": q.Detector, "version": q.Version, "status": q.Status}
			if !q.NoRecall { // a rate nothing measured is left out, not zero
				m["recall"] = q.Recall
			}
			if !q.NoFPR {
				m["fpr"] = q.FPR
			}
			cov[string(id)] = m
		}
		out["coverage"] = cov
	}
	return out
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// writeUnavailable answers a store failure: 503, retryable.
func writeUnavailable(w http.ResponseWriter, err error) {
	w.Header().Set("Retry-After", "1")
	httpjson.Write(w, http.StatusServiceUnavailable, map[string]any{"error": err.Error()})
}

// writeBlocked answers a block decided before any inspection (a quarantined
// agent, a tool call without an AgentPolicy) as a verdict, so it carries a
// request id and every field of one, like the guard's refusals.
func writeBlocked(w http.ResponseWriter, requestID, reason string) {
	httpjson.Write(w, http.StatusOK, verdictJSON(domain.Verdict{RequestID: requestID, Action: domain.ActionBlock, Reasons: []string{reason}}, 0))
}

// readJSON decodes a request body into v. When it cannot, it answers as
// refuseBody does and returns false.
func readJSON(w http.ResponseWriter, dec *json.Decoder, v any) bool {
	if err := dec.Decode(v); err != nil {
		refuseBody(w, err)
		return false
	}
	return true
}

// refuseBody answers a body that did not decode: 413 when it is over the
// limit, 400 otherwise.
func refuseBody(w http.ResponseWriter, err error) {
	if tooBig, ok := errors.AsType[*http.MaxBytesError](err); ok {
		httpjson.Write(w, http.StatusRequestEntityTooLarge, map[string]any{"error": fmt.Sprintf("request body is over %d bytes", tooBig.Limit)})
		return
	}
	httpjson.Write(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
}

// submitPlan records the tools an agent declares for a session before it
// starts (Phase 17.6). The first plan wins; replacing one needs an approver
// key, so a hijacked agent cannot widen its own plan.
func (a *API) submitPlan(w http.ResponseWriter, r *http.Request) {
	if a.Engine.ToolCalls == nil || a.Engine.ToolCalls.Plans == nil {
		httpjson.Write(w, http.StatusNotImplemented, map[string]any{"error": "plan conformance is not enabled"})
		return
	}
	var in struct {
		Agent   string   `json:"agent"`
		Session string   `json:"session"`
		Tools   []string `json:"tools"`
		Replace bool     `json:"replace"`
	}
	if !readJSON(w, json.NewDecoder(r.Body), &in) {
		return
	}
	in.Agent = actingAgent(r, in.Agent) // as /v1/scan does
	if refuseActingFor(w, r, in.Agent) {
		return
	}
	var replacedBy string
	var sess app.Session
	if in.Replace {
		by, ok := a.approver(w, r) // only an approver replaces a plan
		if !ok {
			return
		}
		// The approver, not the agent, names the session whose plan it
		// replaces.
		replacedBy, sess.ID = by, in.Session
	} else {
		// The agent's plan takes its session as a call does (ADR-0044):
		// a signed claim or the key's task binding, the body's
		// session only under sessionSource: client. A plan needs one.
		var ok bool
		if sess, ok = a.session(w, r, in.Agent, app.SessionSources{Client: in.Session}); !ok {
			return
		}
		if sess.ID == "" {
			httpjson.Write(w, http.StatusBadRequest, map[string]any{"error": "a plan needs a session from a session claim or the key's task binding (session_source " +
				string(sess.Origin) + "); the body's session counts only under the AgentPolicy's sessionSource: client"})
			return
		}
	}
	plan, err := a.Engine.ToolCalls.Plans.Submit(r.Context(), domain.Plan{Agent: in.Agent, Session: sess.ID, Tools: in.Tools}, replacedBy)
	switch {
	case errors.Is(err, app.ErrPlanLimit):
		// The agent's own limit: retry once a plan expires.
		httpjson.Write(w, http.StatusTooManyRequests, map[string]any{"error": err.Error()})
		return
	case err != nil: // a full or failed plan store is of no kind: 503
		refuse(w, err)
		return
	}
	httpjson.Write(w, http.StatusCreated, map[string]any{"agent": plan.Agent, "session": plan.Session, "session_source": string(sess.Origin), "tools": plan.Tools,
		"expires_at": plan.ExpiresAt, "replaced_by": plan.ReplacedBy})
}
