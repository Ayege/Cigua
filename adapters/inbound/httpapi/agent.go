package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/thureon/thureon/core/app"
	"github.com/thureon/thureon/core/domain"
)

// Kill switch and task grants (Phase 17.5, 17.9). Both change what an agent
// may do, so only approver keys may call the writing endpoints, and every
// change is written to the audit log when one is configured.

func (a *API) approver(w http.ResponseWriter, r *http.Request) (string, bool) {
	p, ok := principalOf(r)
	if !ok {
		if len(a.principals()) == 0 && !a.Locked {
			// Local, keyless use: the approver names itself (as for approvals).
			if n := r.Header.Get("X-Thureon-Approver"); n != "" {
				return n, true
			}
		}
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "an approver key is required"})
		return "", false
	}
	if !p.Approver {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "this API key is not an approver key"})
		return "", false
	}
	return p.Name, true
}

// auditOrRefuse records a change; when it cannot be recorded it answers 503
// and returns false, so no unaudited change happens (T112, T120).
func (a *API) auditOrRefuse(w http.ResponseWriter, r *http.Request, actor, action, subject string, detail map[string]string) bool {
	if err := a.audit(r.Context(), actor, action, subject, detail); err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "audit log unavailable: " + err.Error()})
		return false
	}
	return true
}

// refuseActingFor answers 403 and returns true when the caller's API key may
// not act for agent.
func refuseActingFor(w http.ResponseWriter, r *http.Request, agent string) bool {
	if mayActFor(r, agent) {
		return false
	}
	writeJSON(w, http.StatusForbidden, map[string]any{"error": "this API key may not act for agent " + agent})
	return true
}

func (a *API) audit(ctx context.Context, actor, action, subject string, detail map[string]string) error {
	if a.Audit == nil {
		return nil
	}
	return a.Audit(ctx, domain.AuditRecord{Time: time.Now(), Actor: actor, Action: action, Subject: subject, Detail: detail})
}

func (a *API) quarantine(w http.ResponseWriter, r *http.Request) {
	if a.Engine.Quarantine == nil {
		writeJSON(w, http.StatusNotImplemented, map[string]any{"error": "quarantine is not enabled"})
		return
	}
	by, ok := a.approver(w, r)
	if !ok {
		return
	}
	var in struct {
		Agent  string `json:"agent"`
		Reason string `json:"reason"`
		Until  string `json:"until"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	e := domain.Quarantine{Agent: in.Agent, Reason: in.Reason, By: by}
	if in.Until != "" {
		t, err := time.Parse(time.RFC3339, in.Until)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "until must be RFC 3339"})
			return
		}
		e.Until = t
	}
	// Audit first: no record, no change (an unaudited kill switch is abusable, T112).
	if !a.auditOrRefuse(w, r, by, "agent.quarantine", in.Agent, map[string]string{"reason": in.Reason, "until": in.Until}) {
		return
	}
	got, err := a.Engine.Quarantine.Add(e)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusCreated, quarantineJSON(got))
}

func (a *API) release(w http.ResponseWriter, r *http.Request) {
	if a.Engine.Quarantine == nil {
		writeJSON(w, http.StatusNotImplemented, map[string]any{"error": "quarantine is not enabled"})
		return
	}
	by, ok := a.approver(w, r)
	if !ok {
		return
	}
	agent := r.URL.Query().Get("agent")
	if !a.auditOrRefuse(w, r, by, "agent.release", agent, nil) {
		return
	}
	if !a.Engine.Quarantine.Lift(agent) {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "no runtime quarantine for " + agent + " (CRD quarantines are lifted by deleting the AgentQuarantine)"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"agent": agent, "released_by": by})
}

func (a *API) listQuarantines(w http.ResponseWriter, _ *http.Request) {
	out := []any{}
	for _, q := range a.Engine.Quarantine.List() {
		out = append(out, quarantineJSON(q))
	}
	writeJSON(w, http.StatusOK, map[string]any{"quarantines": out})
}

func quarantineJSON(q domain.Quarantine) map[string]any {
	m := map[string]any{"agent": q.Agent, "reason": q.Reason, "by": q.By, "since": q.Since, "source": q.Source}
	if !q.Until.IsZero() {
		m["until"] = q.Until
	}
	return m
}

func (a *API) createGrant(w http.ResponseWriter, r *http.Request) {
	if a.Engine.ToolCalls == nil || a.Engine.ToolCalls.Grants == nil {
		writeJSON(w, http.StatusNotImplemented, map[string]any{"error": "task grants are not enabled"})
		return
	}
	by, ok := a.approver(w, r)
	if !ok {
		return
	}
	var in struct {
		Agent      string   `json:"agent"`
		Tools      []string `json:"tools"` // "server/tool" globs
		TTL        string   `json:"ttl"`
		MaxCalls   int      `json:"max_calls"`
		Session    string   `json:"session"`
		DataScopes []string `json:"data_scopes"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	ttl, err := time.ParseDuration(in.TTL)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "ttl must be a duration such as 15m"})
		return
	}
	g := domain.Grant{Agent: in.Agent, TTL: ttl, MaxCalls: in.MaxCalls, Session: in.Session, DataScopes: in.DataScopes, Name: "runtime"}
	for _, t := range in.Tools {
		server, tool := "*", t
		if i := strings.LastIndex(t, "/"); i >= 0 {
			server, tool = t[:i], t[i+1:]
		}
		g.Tools = append(g.Tools, domain.ToolRule{Server: server, Tool: tool})
	}
	if !a.auditOrRefuse(w, r, by, "agent.grant", in.Agent, map[string]string{"ttl": in.TTL, "session": in.Session}) {
		return
	}
	got, err := a.Engine.ToolCalls.Grants.Create(g, by)
	switch {
	case errors.Is(err, app.ErrSelfGrant):
		writeJSON(w, http.StatusForbidden, map[string]any{"error": err.Error()})
		return
	case err != nil:
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"id": got.ID, "agent": got.Agent, "expires_at": got.ExpiresAt,
		"max_calls": got.MaxCalls, "session": got.Session, "granted_by": got.GrantedBy})
}
