package httpapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/internal/httpjson"
)

// Kill switch and task grants (Phase 17.5, 17.9). Both change what an agent
// may do, so only approver keys may call the writing endpoints, and every
// change is written to the audit log when one is configured.
//
// Every writing handler here, for approvals, feedback and suppressions too,
// validates without changing anything, then calls audited, so the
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
		httpjson.Write(w, http.StatusForbidden, map[string]any{"error": "an approver key is required"})
		return "", false
	}
	if !p.Approver {
		httpjson.Write(w, http.StatusForbidden, map[string]any{"error": "this API key is not an approver key"})
		return "", false
	}
	return p.Name, true
}

// audited records a change, then makes it with apply, and reports whether
// it was made. A change that cannot be recorded is not made (503, T112,
// T120). One that fails after its record gets a second record and the
// answer refuse gives: ".refused" when it was refused (an error of a kind:
// a rule, or a store that rejected a stale write), so nothing changed, and
// ".unknown" for any other failure, which may have made the change, such as
// a timeout after the write reached the store.
func (a *API) audited(w http.ResponseWriter, r *http.Request, actor, action, subject string, detail map[string]string, apply func() error) bool {
	if err := a.audit(r.Context(), actor, action, subject, detail); err != nil {
		writeUnavailable(w, fmt.Errorf("audit log unavailable: %w", err))
		return false
	}
	if err := apply(); err != nil {
		outcome := ".refused"
		if domain.ErrorKind(err) == nil {
			outcome, err = ".unknown", fmt.Errorf("the change may have been made: %w", err)
		}
		_ = a.audit(r.Context(), actor, action+outcome, subject, map[string]string{"error": err.Error()})
		refuse(w, err)
		return false
	}
	return true
}

// statusOf maps the core's error kinds to a status, once for every use case.
// Acting on yourself is 403 on every route: the request is valid
// and its record exists, but the caller may not make it.
var statusOf = map[error]int{
	domain.ErrInvalid:   http.StatusBadRequest,
	domain.ErrForbidden: http.StatusForbidden,
	domain.ErrNotFound:  http.StatusNotFound,
	domain.ErrConflict:  http.StatusConflict,
	domain.ErrExpired:   http.StatusGone,
}

// refuse answers a request a use case refused with the status of the
// error's kind; an error of no kind is a store failure: 503, retryable.
func refuse(w http.ResponseWriter, err error) {
	if code, ok := statusOf[domain.ErrorKind(err)]; ok {
		httpjson.Write(w, code, map[string]any{"error": err.Error()})
		return
	}
	writeUnavailable(w, err)
}

// refuseActingFor answers 403 and returns true when the caller's API key may
// not act for agent.
func refuseActingFor(w http.ResponseWriter, r *http.Request, agent string) bool {
	if mayActFor(r, agent) {
		return false
	}
	httpjson.Write(w, http.StatusForbidden, map[string]any{"error": "this API key may not act for agent " + agent})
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
		httpjson.Write(w, http.StatusNotImplemented, map[string]any{"error": "quarantine is not enabled"})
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
			httpjson.Write(w, http.StatusBadRequest, map[string]any{"error": "until must be RFC 3339"})
			return
		}
		e.Until = t
	}
	if err := a.Engine.Quarantine.Validate(e); err != nil {
		refuse(w, err)
		return
	}
	var got domain.Quarantine
	if !a.audited(w, r, by, "agent.quarantine", in.Agent, map[string]string{"reason": in.Reason, "until": in.Until}, func() (err error) {
		got, err = a.Engine.Quarantine.Add(e)
		return err
	}) {
		return
	}
	httpjson.Write(w, http.StatusCreated, quarantineJSON(got))
}

func (a *API) release(w http.ResponseWriter, r *http.Request) {
	if a.Engine.Quarantine == nil {
		httpjson.Write(w, http.StatusNotImplemented, map[string]any{"error": "quarantine is not enabled"})
		return
	}
	by, ok := a.approver(w, r)
	if !ok {
		return
	}
	agent := r.URL.Query().Get("agent")
	if err := a.Engine.Quarantine.Liftable(agent); err != nil {
		refuse(w, err)
		return
	}
	// Another quarantine of the agent (one made by hand) outlives this
	// lift: the audit log records the end of one entry, and "agent.release"
	// only when the agent is free.
	action, detail, held := "agent.release", map[string]string(nil), a.Engine.Quarantine.HeldAfterLift(agent)
	if len(held) > 0 {
		action, detail = "agent.quarantine.end", map[string]string{"still_held_by": app.QuarantineActors(held)}
	}
	if !a.audited(w, r, by, action, agent, detail, func() error { return a.Engine.Quarantine.Lift(agent) }) {
		return
	}
	out := map[string]any{"agent": agent, "released_by": by}
	if len(held) > 0 {
		out["still_quarantined_by"] = app.QuarantineActors(held)
	}
	httpjson.Write(w, http.StatusOK, out)
}

// listQuarantines lists the quarantines of the agents the key is bound to
// (all for an unbound key), as GET /v1/approvals does.
func (a *API) listQuarantines(w http.ResponseWriter, r *http.Request) {
	out := []any{}
	for _, q := range a.Engine.Quarantine.ListWithin(agentScope(r)) {
		out = append(out, quarantineJSON(q))
	}
	httpjson.Write(w, http.StatusOK, map[string]any{"quarantines": out})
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
		httpjson.Write(w, http.StatusNotImplemented, map[string]any{"error": "task grants are not enabled"})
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
		httpjson.Write(w, http.StatusBadRequest, map[string]any{"error": "ttl must be a duration such as 15m"})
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
	if err := a.Engine.ToolCalls.Grants.Validate(g, by); err != nil {
		refuse(w, err)
		return
	}
	var got domain.Grant
	if !a.audited(w, r, by, "agent.grant", in.Agent, map[string]string{"ttl": in.TTL, "session": in.Session}, func() (err error) {
		got, err = a.Engine.ToolCalls.Grants.Create(g, by)
		return err
	}) {
		return
	}
	httpjson.Write(w, http.StatusCreated, map[string]any{"id": got.ID, "agent": got.Agent, "expires_at": got.ExpiresAt,
		"max_calls": got.MaxCalls, "session": got.Session, "granted_by": got.GrantedBy})
}
