package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

// Kill switch and task grants (Phase 17.5, 17.9). Both change what an agent
// may do, so only approver keys may call the writing endpoints, and every
// change is written to the audit log when one is configured.
//
// Every writing handler here, for approvals, feedback and suppressions too,
// validates without changing anything, then calls audited (B129), so the
// log never names a change that did not happen without saying so.

func (a *API) approver(w http.ResponseWriter, r *http.Request) (string, bool) {
	p, ok := principalOf(r)
	if !ok {
		if len(a.principals()) == 0 && !a.Locked {
			// Local, keyless use: the approver names itself (as for approvals).
			if n := r.Header.Get("X-Cigua-Approver"); n != "" {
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

// audited records a change, then makes it with apply, and reports whether
// it was made. A change that cannot be recorded is not made (503, T112,
// T120); one that fails after its record gets a ".refused" record and the
// answer refuseChange gives.
func (a *API) audited(w http.ResponseWriter, r *http.Request, actor, action, subject string, detail map[string]string, apply func() error) bool {
	if err := a.audit(r.Context(), actor, action, subject, detail); err != nil {
		writeUnavailable(w, fmt.Errorf("audit log unavailable: %w", err))
		return false
	}
	if err := apply(); err != nil {
		_ = a.audit(r.Context(), actor, action+".refused", subject, map[string]string{"error": err.Error()})
		refuseChange(w, err)
		return false
	}
	return true
}

// refusals maps the use cases' refusals to a status.
var refusals = []struct {
	err  error
	code int
}{
	{app.ErrReasonRequired, http.StatusBadRequest},
	{app.ErrApproverRequired, http.StatusForbidden},
	{app.ErrSelfApproval, http.StatusForbidden},
	{app.ErrApprovalNotFound, http.StatusNotFound},
	{app.ErrNoRuntimeQuarantine, http.StatusNotFound},
	{app.ErrFeedbackNotFound, http.StatusNotFound},
	{app.ErrSuppressionNotFound, http.StatusNotFound},
	{app.ErrApprovalNotPending, http.StatusConflict},
	{domain.ErrApprovalTransition, http.StatusConflict},
	{domain.ErrFeedbackTransition, http.StatusConflict},
	{app.ErrSelfReview, http.StatusConflict},
	{ports.ErrConflict, http.StatusConflict},
	{app.ErrApprovalExpired, http.StatusGone},
}

// refuseChange answers a change that was not made with the status of its
// refusal; any other error is a store failure: 503, retryable.
func refuseChange(w http.ResponseWriter, err error) {
	for _, r := range refusals {
		if errors.Is(err, r.err) {
			writeJSON(w, r.code, map[string]any{"error": err.Error()})
			return
		}
	}
	writeUnavailable(w, err)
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
	if !readJSON(w, json.NewDecoder(r.Body), &in) {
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
	if err := a.Engine.Quarantine.Validate(e); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	var got domain.Quarantine
	if !a.audited(w, r, by, "agent.quarantine", in.Agent, map[string]string{"reason": in.Reason, "until": in.Until}, func() (err error) {
		got, err = a.Engine.Quarantine.Add(e)
		return err
	}) {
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
	if err := a.Engine.Quarantine.Liftable(agent); err != nil {
		refuseChange(w, err)
		return
	}
	if !a.audited(w, r, by, "agent.release", agent, nil, func() error { return a.Engine.Quarantine.Lift(agent) }) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"agent": agent, "released_by": by})
}

// listQuarantines lists the quarantines of the agents the key is bound to
// (all for an unbound key), as GET /v1/approvals does (B130).
func (a *API) listQuarantines(w http.ResponseWriter, r *http.Request) {
	out := []any{}
	for _, q := range a.Engine.Quarantine.ListWithin(agentScope(r)) {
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
	if !readJSON(w, json.NewDecoder(r.Body), &in) {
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
	switch err := a.Engine.ToolCalls.Grants.Validate(g, by); {
	case errors.Is(err, app.ErrSelfGrant):
		writeJSON(w, http.StatusForbidden, map[string]any{"error": err.Error()})
		return
	case err != nil:
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	var got domain.Grant
	if !a.audited(w, r, by, "agent.grant", in.Agent, map[string]string{"ttl": in.TTL, "session": in.Session}, func() (err error) {
		got, err = a.Engine.ToolCalls.Grants.Create(g, by)
		return err
	}) {
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"id": got.ID, "agent": got.Agent, "expires_at": got.ExpiresAt,
		"max_calls": got.MaxCalls, "session": got.Session, "granted_by": got.GrantedBy})
}
