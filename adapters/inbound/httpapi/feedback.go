package httpapi

import (
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/internal/httpjson"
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
// reporter's own case. A case whose quorum asks for two reviewers stays
// pending after the first accept, with the accept in its approvals.
// Reports and reviews are audited (refused when the audit log is set and
// unavailable).

func (a *API) registerFeedback(rs *routes) {
	if a.Query.Feedback == nil {
		return
	}
	rs.add("GET /v1/feedback", a.queryAuth(a.listFeedback))
	rs.add("POST /v1/feedback", a.queryAuth(a.addFeedback))
	rs.add("POST /v1/feedback/{id}/review", a.queryAuth(a.reviewFeedback))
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
		httpjson.Write(w, http.StatusBadRequest, map[string]any{"error": "status must be pending, accepted or rejected"})
		return
	}
	cases, err := a.Query.Feedback.List(r.Context(), status)
	if err != nil {
		httpjson.Write(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	_, content := a.caller(r)
	out := []any{}
	for _, c := range cases {
		out = append(out, feedbackJSON(c, content))
	}
	httpjson.Write(w, http.StatusOK, map[string]any{"cases": out, "content": content})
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
	if !readJSON(w, json.NewDecoder(r.Body), &in) {
		return
	}
	reporter, _ := a.caller(r)
	if reporter == "" {
		httpjson.Write(w, http.StatusBadRequest, map[string]any{"error": "name the reporter (X-Cigua-Approver) on a keyless API"})
		return
	}
	c, err := a.Query.Feedback.Validate(domain.FeedbackCase{Label: domain.FeedbackLabel(in.Label), DetectionID: domain.DetectionID(in.Detection),
		Direction: domain.Direction(strings.ToUpper(in.Direction)), Content: in.Content, Language: in.Language,
		Note: in.Note, DecisionRef: in.Decision, Reporter: reporter})
	if err != nil {
		refuse(w, err)
		return
	}
	// What can fail now is masking or the store: the case is not kept.
	if !a.audited(w, r, reporter, "feedback.add", in.Detection, map[string]string{"label": in.Label, "decision": in.Decision}, func() (err error) {
		c, err = a.Query.Feedback.Add(r.Context(), c)
		return err
	}) {
		return
	}
	httpjson.Write(w, http.StatusCreated, feedbackJSON(c, false))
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
	if !readJSON(w, json.NewDecoder(r.Body), &in) {
		return
	}
	if in.Accept == nil {
		httpjson.Write(w, http.StatusBadRequest, map[string]any{"error": `give {"accept": true|false, "reason": "..."}`})
		return
	}
	id := r.PathValue("id")
	verdict := "reject"
	if *in.Accept {
		verdict = "accept"
	}
	if _, err := a.Query.Feedback.Reviewable(r.Context(), id, *in.Accept, by, in.Reason); err != nil {
		refuse(w, err)
		return
	}
	var c domain.FeedbackCase
	if !a.audited(w, r, by, "feedback."+verdict, id, map[string]string{"reason": in.Reason}, func() (err error) {
		c, err = a.Query.Feedback.Review(r.Context(), id, *in.Accept, by, in.Reason)
		return err
	}) {
		return
	}
	httpjson.Write(w, http.StatusOK, feedbackJSON(c, false))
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
	if len(c.Approvals) > 0 {
		approvals := make([]map[string]any, 0, len(c.Approvals))
		for _, a := range c.Approvals {
			approvals = append(approvals, map[string]any{"reviewer": a.Reviewer, "at": a.At.UTC().Format(time.RFC3339)})
		}
		m["approvals"] = approvals
	}
	if c.Quorum.Reviewers > 0 { // set on cases read back, not on a new one
		q := map[string]any{"reviewers": c.Quorum.Reviewers}
		if len(c.Quorum.Reasons) > 0 {
			q["reasons"] = c.Quorum.Reasons
		}
		if len(c.Quorum.Contradicts) > 0 {
			q["contradicts"] = c.Quorum.Contradicts
		}
		m["quorum"] = q
	}
	if content {
		m["content"] = c.Content
	}
	return m
}
