package httpapi

import (
	"encoding/json"
	"net/http"
	"time"

	"github.com/ayege/cigua/core/domain"
)

// Alerting and suppressions (ADR-0030), served beside search:
//
//	GET    /v1/alerts             the rules and when each last fired
//	GET    /v1/suppressions       all suppressions, with active true/false
//	POST   /v1/suppressions       {collection, query, reason, expires|ttl}
//	DELETE /v1/suppressions/{id}
//
// Query and approver keys may read. Only approver keys may create or
// remove a suppression, because it hides records from alerts; every change
// is audited (refused when the audit log is set and unavailable) and
// recorded in the decision log.

// maxSuppressionBody bounds a suppression request.
const maxSuppressionBody = 64 << 10

func (a *API) registerAlerts(mux *http.ServeMux) {
	q := a.Query
	if q.Alerts != nil {
		mux.HandleFunc("GET /v1/alerts", a.queryAuth(q.alerts))
	}
	if q.Suppressions == nil {
		return
	}
	mux.HandleFunc("GET /v1/suppressions", a.queryAuth(q.listSuppressions))
	mux.HandleFunc("POST /v1/suppressions", a.queryAuth(a.createSuppression))
	mux.HandleFunc("DELETE /v1/suppressions/{id}", a.queryAuth(a.removeSuppression))
}

func (q *QueryAPI) alerts(w http.ResponseWriter, _ *http.Request) {
	out := []any{}
	for _, s := range q.Alerts.Status() {
		m := map[string]any{"name": s.Rule.Name, "view": s.Rule.View, "query": s.Rule.Query, "threshold": max(s.Rule.Threshold, 1),
			"window": s.Rule.Window.String(), "channels": s.Rule.Channels}
		if s.Rule.Cooldown > 0 {
			m["cooldown"] = s.Rule.Cooldown.String()
		}
		if s.Rule.Severity > 0 {
			m["severity"] = s.Rule.Severity.String()
		}
		if !s.LastFired.IsZero() {
			m["last_fired"] = s.LastFired.UTC()
		}
		out = append(out, m)
	}
	writeJSON(w, http.StatusOK, map[string]any{"rules": out})
}

func (q *QueryAPI) listSuppressions(w http.ResponseWriter, r *http.Request) {
	all, err := q.Suppressions.Store.List(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	now := q.now()
	out := []any{}
	for _, s := range all {
		m := suppressionJSON(s)
		m["active"] = s.Active(now)
		out = append(out, m)
	}
	writeJSON(w, http.StatusOK, map[string]any{"suppressions": out})
}

func (a *API) createSuppression(w http.ResponseWriter, r *http.Request) {
	by, ok := a.approver(w, r)
	if !ok {
		return
	}
	var in struct {
		Collection string    `json:"collection"`
		Query      string    `json:"query"`
		Reason     string    `json:"reason"`
		Expires    time.Time `json:"expires"`
		TTL        string    `json:"ttl"` // instead of expires, e.g. "24h"
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxSuppressionBody)
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	if in.TTL != "" {
		d, err := time.ParseDuration(in.TTL)
		if err != nil || !in.Expires.IsZero() {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "give expires or a ttl such as 24h, not both"})
			return
		}
		in.Expires = a.Query.now().Add(d)
	}
	s := domain.Suppression{Collection: in.Collection, Query: in.Query, Reason: in.Reason, By: by, Expires: in.Expires}
	if err := a.Query.Suppressions.Validate(s); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	if !a.auditOrRefuse(w, r, by, "suppression.create", in.Collection+": "+in.Query,
		map[string]string{"reason": in.Reason, "expires": in.Expires.UTC().Format(time.RFC3339)}) {
		return
	}
	s, err := a.Query.Suppressions.Create(r.Context(), s)
	switch {
	case err != nil:
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
	default:
		writeJSON(w, http.StatusCreated, suppressionJSON(s))
	}
}

func (a *API) removeSuppression(w http.ResponseWriter, r *http.Request) {
	by, ok := a.approver(w, r)
	if !ok {
		return
	}
	id := r.PathValue("id")
	if !a.auditOrRefuse(w, r, by, "suppression.remove", id, nil) {
		return
	}
	found, err := a.Query.Suppressions.Remove(r.Context(), id, by)
	switch {
	case err != nil:
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
	case !found:
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "no suppression " + id})
	default:
		writeJSON(w, http.StatusOK, map[string]any{"removed": id})
	}
}

func suppressionJSON(s domain.Suppression) map[string]any {
	return map[string]any{"id": s.ID, "collection": s.Collection, "query": s.Query, "reason": s.Reason, "by": s.By,
		"created": s.Created.UTC(), "expires": s.Expires.UTC()}
}
