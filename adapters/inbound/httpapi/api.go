// Package httpapi is the Scan API: the API-intercept mode of the runtime
// guard for applications and SDKs that call Thureon explicitly.
//
//	POST /v1/scan          {content, direction, protocol, grounding_context, attributes, route}
//	POST /v1/scan/message  {path, body, direction: request|response, content_type, route, agent}
//	POST /v1/toolcall      {agent, server, tool, arguments, route}
//	GET  /healthz
package httpapi

import (
	"bytes"
	"crypto/subtle"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/thureon/thureon/adapters/inbound/guard"
	"github.com/thureon/thureon/core/app"
	"github.com/thureon/thureon/core/domain"
	"github.com/thureon/thureon/core/ports"
)

// API serves the Scan API.
type API struct {
	Engine  *guard.Engine
	IDs     ports.IDGen
	APIKeys []string // Bearer tokens; empty disables auth (bind to localhost only)
	MaxBody int64
}

// Handler returns the HTTP handler.
func (a *API) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/scan", a.auth(a.scan))
	mux.HandleFunc("POST /v1/scan/message", a.auth(a.message))
	mux.HandleFunc("POST /v1/toolcall", a.auth(a.toolcall))
	mux.HandleFunc("GET /v1/approvals", a.auth(a.listApprovals))
	mux.HandleFunc("POST /v1/approvals/{id}/{decision}", a.auth(a.decideApproval))
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) })
	return mux
}

func (a *API) auth(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if len(a.APIKeys) > 0 {
			tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
			ok := false
			for _, k := range a.APIKeys {
				if subtle.ConstantTimeCompare([]byte(tok), []byte(k)) == 1 {
					ok = true
				}
			}
			if !ok {
				writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "invalid or missing API key"})
				return
			}
		}
		max := a.MaxBody
		if max == 0 {
			max = 8 << 20
		}
		r.Body = http.MaxBytesReader(w, r.Body, max)
		if ce := r.Header.Get("Content-Encoding"); ce != "" {
			// Compressed API requests are decoded with the guard's limits;
			// anything else is refused rather than parsed blind (T100).
			raw, err := io.ReadAll(r.Body)
			if err != nil {
				writeJSON(w, http.StatusRequestEntityTooLarge, map[string]any{"error": "request body too large or unreadable"})
				return
			}
			dec, _, err := guard.Decode(ce, raw, a.Engine.Decode)
			if err != nil {
				writeJSON(w, guard.DecodeStatus(err), map[string]any{"error": err.Error()})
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
}

func (a *API) scan(w http.ResponseWriter, r *http.Request) {
	var in scanReq
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	if in.Direction == "" {
		in.Direction = string(domain.DirectionPrompt)
	}
	if in.Protocol == "" {
		in.Protocol = string(domain.ProtocolLLMChat)
	}
	if in.RequestID == "" {
		in.RequestID = a.IDs.NewID()
	}
	prof := domain.DefaultProfile()
	if a.Engine.Profile != nil {
		prof = a.Engine.Profile(in.Route)
	}
	attrs := in.Attributes
	if attrs == nil {
		attrs = map[string]string{}
	}
	if len(prof.BlockedTopics) > 0 && attrs["blocked_topics"] == "" {
		attrs["blocked_topics"] = strings.Join(prof.BlockedTopics, ",")
	}
	if len(prof.AllowedTopics) > 0 && attrs["allowed_topics"] == "" {
		attrs["allowed_topics"] = strings.Join(prof.AllowedTopics, ",")
	}
	// The exfiltration allowlist comes from the profile only: a caller must
	// not be able to allowlist its own exfiltration host.
	delete(attrs, app.AttrAllowedRenderDomains)
	if len(prof.AllowedRenderDomains) > 0 {
		attrs[app.AttrAllowedRenderDomains] = strings.Join(prof.AllowedRenderDomains, ",")
	}
	start := time.Now()
	v, err := a.Engine.Inspect.Inspect(r.Context(), prof, domain.Content{
		RequestID: in.RequestID, Direction: domain.Direction(in.Direction), Protocol: domain.Protocol(in.Protocol),
		Body: []byte(in.Content), Grounding: []byte(in.Grounding), Attributes: attrs,
	})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, verdictJSON(v, time.Since(start)))
}

type messageReq struct {
	Path        string          `json:"path"`
	Body        json.RawMessage `json:"body"`
	Direction   string          `json:"direction"` // request | response
	ContentType string          `json:"content_type"`
	Route       string          `json:"route"`
	Agent       string          `json:"agent"`
	Peer        string          `json:"peer"`
}

func (a *API) message(w http.ResponseWriter, r *http.Request) {
	var in messageReq
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	body := []byte(in.Body)
	var s string
	if json.Unmarshal(body, &s) == nil { // body given as a JSON string
		body = []byte(s)
	}
	m := guard.Meta{RequestID: a.IDs.NewID(), Path: in.Path, Route: in.Route, Agent: in.Agent, Peer: in.Peer}
	var out guard.Outcome
	if in.Direction == "response" {
		out = a.Engine.Response(r.Context(), m, guard.DetectFormat(in.Path, body), in.ContentType, body)
	} else {
		out = a.Engine.Request(r.Context(), m, body)
	}
	resp := map[string]any{"action": out.Action.String(), "reasons": nonNil(out.Reasons), "format": out.Format, "request_id": m.RequestID}
	var vs []any
	for _, v := range out.Verdicts {
		vs = append(vs, verdictJSON(v, v.Latency))
	}
	resp["verdicts"] = vs
	if out.Mutated || out.Action == domain.ActionBlock {
		resp["body"] = string(out.Body)
	}
	writeJSON(w, http.StatusOK, resp)
}

type toolReq struct {
	Agent     string         `json:"agent"`
	Server    string         `json:"server"`
	Tool      string         `json:"tool"`
	Arguments map[string]any `json:"arguments"`
	Route     string         `json:"route"`
	Protocol  string         `json:"protocol"`
}

func (a *API) toolcall(w http.ResponseWriter, r *http.Request) {
	var in toolReq
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	if a.Engine.ToolCalls == nil || a.Engine.AgentPolicy == nil {
		writeJSON(w, http.StatusNotImplemented, map[string]any{"error": "agent policies are not configured"})
		return
	}
	pol, ok := a.Engine.AgentPolicy(in.Agent)
	if !ok {
		writeJSON(w, http.StatusOK, map[string]any{"action": "block", "reasons": []string{"no AgentPolicy for " + in.Agent}})
		return
	}
	proto := domain.ProtocolMCP
	if in.Protocol != "" {
		proto = domain.Protocol(in.Protocol)
	}
	prof := domain.DefaultProfile()
	if a.Engine.Profile != nil {
		prof = a.Engine.Profile(in.Route)
	}
	start := time.Now()
	v, err := a.Engine.ToolCalls.Decide(r.Context(), prof, pol, domain.ToolCall{
		RequestID: a.IDs.NewID(), Agent: in.Agent, Server: in.Server, Tool: in.Tool, Arguments: in.Arguments, Protocol: proto,
	})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, verdictJSON(v, time.Since(start)))
}

func (a *API) listApprovals(w http.ResponseWriter, r *http.Request) {
	if a.Engine.Approvals == nil {
		writeJSON(w, http.StatusNotImplemented, map[string]any{"error": "approvals are not enabled"})
		return
	}
	st := domain.ApprovalStatus(r.URL.Query().Get("status"))
	as, err := a.Engine.Approvals.Store.List(r.Context(), st)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	out := make([]any, 0, len(as))
	for _, x := range as {
		out = append(out, approvalJSON(x))
	}
	writeJSON(w, http.StatusOK, map[string]any{"approvals": out})
}

func (a *API) decideApproval(w http.ResponseWriter, r *http.Request) {
	if a.Engine.Approvals == nil {
		writeJSON(w, http.StatusNotImplemented, map[string]any{"error": "approvals are not enabled"})
		return
	}
	d := r.PathValue("decision")
	if d != "approve" && d != "deny" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "decision must be approve or deny"})
		return
	}
	var in struct {
		Reason string `json:"reason"`
	}
	_ = json.NewDecoder(r.Body).Decode(&in)
	approver := r.Header.Get("X-Thureon-Approver")
	x, err := a.Engine.Approvals.Decide(r.Context(), r.PathValue("id"), d == "approve", approver, in.Reason)
	if err != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, approvalJSON(x))
}

func approvalJSON(x domain.Approval) map[string]any {
	return map[string]any{"id": x.ID, "status": x.Status, "agent": x.Agent, "server": x.Server, "tool": x.Tool,
		"arguments": x.Arguments, "reason": x.Reason, "approver": x.Approver, "created": x.Created, "expires_at": x.ExpiresAt}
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
	return out
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
