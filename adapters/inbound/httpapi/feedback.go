package httpapi

import (
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
)

// Feedback (ADR-0035), served beside search on a store-mode worker:
//
//	GET  /v1/feedback?status=pending|accepted|rejected
//	POST /v1/feedback                {label, detection, direction, content, language, note, decision}
//	POST /v1/feedback/{id}/review    {accept, reason}
//
// Query and approver keys may report and list. Cases hold masked
// reproductions of prompts, so only approver keys see their content; a
// query key sees the metadata. Only an approver key may review, never the
// reporter's own case. Reports and reviews are audited (refused when the
// audit log is set and unavailable).

func (a *API) registerFeedback(mux *http.ServeMux) {
	if a.Query.Feedback == nil {
		return
	}
	mux.HandleFunc("GET /v1/feedback", a.queryAuth(a.listFeedback))
	mux.HandleFunc("POST /v1/feedback", a.queryAuth(a.addFeedback))
	mux.HandleFunc("POST /v1/feedback/{id}/review", a.queryAuth(a.reviewFeedback))
}

// caller names who makes a request: the key's principal, or on a keyless
// local API the name the client gives (X-Cigua-Approver).
func (a *API) caller(r *http.Request) (name string, approver bool) {
	if p, ok := principalOf(r); ok {
		return p.Name, p.Approver
	}
	if len(a.principals()) == 0 && !a.Locked {
		return r.Header.Get("X-Cigua-Approver"), true
	}
	return "", false
}

func (a *API) listFeedback(w http.ResponseWriter, r *http.Request) {
	status := domain.FeedbackStatus(r.URL.Query().Get("status"))
	switch status {
	case "", domain.FeedbackPending, domain.FeedbackAccepted, domain.FeedbackRejected:
	default:
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "status must be pending, accepted or rejected"})
		return
	}
	cases, err := a.Query.Feedback.List(r.Context(), status)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	_, content := a.caller(r)
	out := []any{}
	for _, c := range cases {
		out = append(out, feedbackJSON(c, content))
	}
	writeJSON(w, http.StatusOK, map[string]any{"cases": out, "content": content})
}

func (a *API) addFeedback(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Label     string `json:"label"`
		Detection string `json:"detection"`
		Direction string `json:"direction"`
		Content   string `json:"content"`
		Language  string `json:"language"`
		Note      string `json:"note"`
		Decision  string `json:"decision"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, app.MaxFeedbackBytes*2)
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	reporter, _ := a.caller(r)
	if reporter == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "name the reporter (X-Cigua-Approver) on a keyless API"})
		return
	}
	c := domain.FeedbackCase{Label: domain.FeedbackLabel(in.Label), DetectionID: domain.DetectionID(in.Detection),
		Direction: domain.Direction(strings.ToUpper(in.Direction)), Content: in.Content, Language: in.Language,
		Note: in.Note, DecisionRef: in.Decision, Reporter: reporter}
	if !a.auditOrRefuse(w, r, reporter, "feedback.add", in.Detection, map[string]string{"label": in.Label, "decision": in.Decision}) {
		return
	}
	c, err := a.Query.Feedback.Add(r.Context(), c)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusCreated, feedbackJSON(c, false))
}

func (a *API) reviewFeedback(w http.ResponseWriter, r *http.Request) {
	by, ok := a.approver(w, r)
	if !ok {
		return
	}
	var in struct {
		Accept *bool  `json:"accept"`
		Reason string `json:"reason"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil || in.Accept == nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": `give {"accept": true|false, "reason": "..."}`})
		return
	}
	if !*in.Accept && strings.TrimSpace(in.Reason) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "a rejection needs a reason"})
		return
	}
	id := r.PathValue("id")
	verdict := "reject"
	if *in.Accept {
		verdict = "accept"
	}
	if !a.auditOrRefuse(w, r, by, "feedback."+verdict, id, map[string]string{"reason": in.Reason}) {
		return
	}
	c, err := a.Query.Feedback.Review(r.Context(), id, *in.Accept, by, in.Reason)
	switch {
	case err != nil && c.ID == "":
		writeJSON(w, http.StatusNotFound, map[string]any{"error": err.Error()})
	case err != nil:
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error()})
	default:
		writeJSON(w, http.StatusOK, feedbackJSON(c, false))
	}
}

// feedbackJSON uses the field names of the feedback file (feedbackfile).
func feedbackJSON(c domain.FeedbackCase, content bool) map[string]any {
	m := map[string]any{"id": c.ID, "time": c.Time.UTC(), "label": c.Label, "detection": c.DetectionID, "direction": c.Direction,
		"status": c.Status, "reporter": c.Reporter, "masked": c.Masked, "bytes": len(c.Content)}
	for k, v := range map[string]string{"language": c.Language, "note": c.Note, "decision": c.DecisionRef, "reviewer": c.Reviewer, "reason": c.Reason} {
		if v != "" {
			m[k] = v
		}
	}
	if !c.ReviewedAt.IsZero() {
		m["reviewedAt"] = c.ReviewedAt.UTC().Format(time.RFC3339)
	}
	if content {
		m["content"] = c.Content
	}
	return m
}
