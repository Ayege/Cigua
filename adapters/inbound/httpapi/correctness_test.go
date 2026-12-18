package httpapi

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
	"github.com/ayege/cigua/core/ports/fakes"
)

// auditedAPI is an approval API with quarantine, grants and plans whose
// audit records are collected.
func auditedAPI(t *testing.T) (*API, *httptest.Server, func() []string) {
	t.Helper()
	var recs []string
	a := &API{Principals: ParsePrincipals("bot=apptok@spiffe://acme/*,other=othertok@spiffe://other/*", "alice=atok"),
		Audit: func(_ context.Context, r domain.AuditRecord) error {
			recs = append(recs, r.Action+" "+r.Subject)
			return nil
		}}
	srv, _ := approvalAPI(t, a)
	clock := fakes.Clock{T: time.Unix(0, 0)}
	a.Engine.Quarantine = &app.Quarantines{Clock: clock}
	a.Engine.ToolCalls.Grants = &app.GrantLedger{Clock: clock, IDs: &fakes.IDGen{}}
	a.Engine.ToolCalls.Plans = &app.PlanRegistry{Store: &fakes.Plans{}, Clock: clock, MaxPlansPerAgent: 1}
	return a, srv, func() []string { return recs }
}

// TestRefusedChangesAreNotAudited (B129): a change the API refuses is
// refused before its audit record, so the log never names it.
func TestRefusedChangesAreNotAudited(t *testing.T) {
	_, srv, audited := auditedAPI(t)
	for _, tc := range []struct {
		name, method, path, body string
		want                     int
	}{
		{"quarantine a glob", "POST", "/v1/quarantine", `{"agent":"spiffe://acme/*","reason":"x"}`, http.StatusBadRequest},
		{"quarantine nobody", "POST", "/v1/quarantine", `{"reason":"x"}`, http.StatusBadRequest},
		{"release an agent that is not quarantined", "DELETE", "/v1/quarantine?agent=spiffe://acme/bot", "", http.StatusNotFound},
		{"grant without tools", "POST", "/v1/grants", `{"agent":"spiffe://acme/bot","ttl":"15m"}`, http.StatusBadRequest},
		{"grant with a zero ttl", "POST", "/v1/grants", `{"agent":"spiffe://acme/bot","tools":["crm/x"],"ttl":"0s"}`, http.StatusBadRequest},
		{"decide an unknown approval", "POST", "/v1/approvals/no-such-id/approve", "", http.StatusNotFound},
	} {
		if code, out := do(t, srv, tc.method, tc.path, "atok", tc.body); code != tc.want {
			t.Errorf("%s: %d %v, want %d", tc.name, code, out, tc.want)
		}
	}
	if got := audited(); len(got) != 0 {
		t.Fatalf("refused changes were audited: %q", got)
	}
}

// TestDenialNeedsAReasonOverHTTP (B51): the use case refuses a denial
// without a reason, so the Scan API answers 400 and audits nothing.
func TestDenialNeedsAReasonOverHTTP(t *testing.T) {
	_, srv, audited := auditedAPI(t)
	_, out := do(t, srv, "POST", "/v1/toolcall", "apptok", `{"agent":"spiffe://acme/bot","server":"payments","tool":"refund","arguments":{"order":"1"}}`)
	id, _ := out["approval_id"].(string)
	if id == "" {
		t.Fatalf("no approval: %v", out)
	}
	for _, body := range []string{"", `{"reason":"  "}`} {
		if code, out := do(t, srv, "POST", "/v1/approvals/"+id+"/deny", "atok", body); code != http.StatusBadRequest {
			t.Fatalf("deny with body %q = %d %v, want 400", body, code, out)
		}
	}
	if got := audited(); len(got) != 0 {
		t.Fatalf("a refused denial was audited: %q", got)
	}
	if code, _ := do(t, srv, "POST", "/v1/approvals/"+id+"/deny", "atok", `{"reason":"wrong order"}`); code != http.StatusOK {
		t.Fatalf("deny with a reason = %d", code)
	}
}

// TestFailedWriteAfterAuditIsRecorded (B129, B91): a write that fails after
// its audit record gets a second record. A store failure may have made the
// change, so the record says ".unknown", never ".refused", and so does the
// answer.
func TestFailedWriteAfterAuditIsRecorded(t *testing.T) {
	a, srv, audited := auditedAPI(t)
	a.Engine.Quarantine.Store = failingQuarantines{}
	code, out := do(t, srv, "POST", "/v1/quarantine", "atok", `{"agent":"spiffe://acme/bot","reason":"x"}`)
	if msg, _ := out["error"].(string); code != http.StatusServiceUnavailable || !strings.Contains(msg, "may have been made") {
		t.Fatalf("a store failure = %d %v, want 503 saying the change may have been made", code, out)
	}
	want := "agent.quarantine spiffe://acme/bot,agent.quarantine.unknown spiffe://acme/bot"
	if got := strings.Join(audited(), ","); got != want {
		t.Fatalf("audit = %q, want %q", got, want)
	}
	// With a shared store only the delete knows whether there is a
	// quarantine, so a failed release is followed by its second record. The
	// store cannot be read, so whether another entry holds the agent is not
	// known: it is the end of one entry, not a release (B560).
	if code, _ := do(t, srv, "DELETE", "/v1/quarantine?agent=spiffe://acme/bot", "atok", ""); code != http.StatusServiceUnavailable {
		t.Fatalf("a release while the store fails = %d, want 503", code)
	}
	want += ",agent.quarantine.end spiffe://acme/bot,agent.quarantine.end.unknown spiffe://acme/bot"
	if got := strings.Join(audited(), ","); got != want {
		t.Fatalf("audit = %q, want %q", got, want)
	}
}

type failingQuarantines struct{ ports.QuarantineStore }

func (failingQuarantines) Put(context.Context, domain.Quarantine) error {
	return errors.New("etcd is down")
}
func (failingQuarantines) List(context.Context) ([]domain.Quarantine, error) {
	return nil, errors.New("etcd is down")
}

// TestQuarantineListIsLimitedToTheKeysAgents (B130): a key bound to an
// identity pattern lists only those agents' quarantines, as for approvals.
func TestQuarantineListIsLimitedToTheKeysAgents(t *testing.T) {
	_, srv, _ := auditedAPI(t)
	for _, agent := range []string{"spiffe://acme/bot", "spiffe://other/bot"} {
		if code, _ := do(t, srv, "POST", "/v1/quarantine", "atok", `{"agent":"`+agent+`","reason":"secret reason"}`); code != http.StatusCreated {
			t.Fatalf("quarantine %s: %d", agent, code)
		}
	}
	for tok, want := range map[string]string{"apptok": "spiffe://acme/bot", "othertok": "spiffe://other/bot", "atok": "spiffe://acme/bot,spiffe://other/bot"} {
		_, out := do(t, srv, "GET", "/v1/quarantine", tok, "")
		var got []string
		for _, q := range out["quarantines"].([]any) {
			got = append(got, q.(map[string]any)["agent"].(string))
		}
		if strings.Join(got, ",") != want {
			t.Errorf("%s lists %v, want %s", tok, got, want)
		}
	}
}

// TestReplyShapes (B131, B78, B90): bodies over the limit answer 413, a
// malformed decision body 400, early tool-call blocks are verdicts with a
// request id, lists are never null, the plan limit is 429 and a failing
// approval store 503.
func TestReplyShapes(t *testing.T) {
	t.Run("oversized body is 413", func(t *testing.T) {
		a, srv, _ := auditedAPI(t)
		a.MaxBody = 64
		if code, out := do(t, srv, "POST", "/v1/scan", "apptok", `{"content":"`+strings.Repeat("x", 100)+`"}`); code != http.StatusRequestEntityTooLarge {
			t.Errorf("oversized body = %d %v, want 413", code, out)
		}
	})
	t.Run("malformed decision body is 400", func(t *testing.T) {
		_, srv, _ := auditedAPI(t)
		if code, _ := do(t, srv, "POST", "/v1/approvals/x/approve", "atok", `{"reason":`); code != http.StatusBadRequest {
			t.Errorf("malformed decision body = %d, want 400", code)
		}
	})
	t.Run("early blocks are full verdicts", func(t *testing.T) {
		a, srv, _ := auditedAPI(t)
		call := `{"agent":"spiffe://acme/bot","server":"s","tool":"t","arguments":{}}`
		check := func(name string) {
			t.Helper()
			_, out := do(t, srv, "POST", "/v1/toolcall", "apptok", call)
			if id, _ := out["request_id"].(string); out["action"] != "block" || id == "" || out["fired"] == nil || out["failed_detectors"] == nil {
				t.Errorf("%s: early block is not a full verdict: %v", name, out)
			}
		}
		_, _ = a.Engine.Quarantine.Add(domain.Quarantine{Agent: "spiffe://acme/bot", By: "alice"})
		check("quarantine")
		a.Engine.AgentPolicy = func(string) (domain.AgentPolicy, bool) { return domain.AgentPolicy{}, false }
		_ = a.Engine.Quarantine.Lift("spiffe://acme/bot")
		check("no policy")
	})
	t.Run("lists are never null", func(t *testing.T) {
		_, srv, _ := auditedAPI(t)
		_, out := do(t, srv, "POST", "/v1/toolcall", "apptok", `{"agent":"spiffe://acme/bot","server":"payments","tool":"refund"}`)
		_, appr := do(t, srv, "GET", "/v1/approvals/"+out["approval_id"].(string), "atok", "")
		if args, ok := appr["arguments"].(map[string]any); !ok || len(args) != 0 {
			t.Errorf("approval arguments = %#v, want {}", appr["arguments"])
		}
		code, msg := do(t, srv, "POST", "/v1/scan/message", "apptok", `{"path":"/v1/chat/completions","agent":"spiffe://acme/bot","body":{"model":"m","messages":[]}}`)
		if _, ok := msg["verdicts"].([]any); !ok {
			t.Errorf("verdicts = %d %#v, want []", code, msg)
		}
	})
	t.Run("plan limit is 429", func(t *testing.T) {
		_, srv, _ := auditedAPI(t) // one live plan per agent
		plan := func(session string) string {
			return `{"agent":"spiffe://acme/bot","session":"` + session + `","tools":["crm/*"]}`
		}
		if code, out := do(t, srv, "POST", "/v1/plans", "apptok", plan("s1")); code != http.StatusCreated {
			t.Fatalf("first plan = %d %v", code, out)
		}
		if code, _ := do(t, srv, "POST", "/v1/plans", "apptok", plan("s2")); code != http.StatusTooManyRequests {
			t.Errorf("plan over the agent's limit = %d, want 429", code)
		}
	})
	t.Run("failing approval store is 503", func(t *testing.T) {
		a, srv, _ := auditedAPI(t)
		a.Engine.Approvals.Store = failingApprovalList{a.Engine.Approvals.Store}
		if code, _ := do(t, srv, "GET", "/v1/approvals", "atok", ""); code != http.StatusServiceUnavailable {
			t.Errorf("listing while the store fails = %d, want 503", code)
		}
	})
}

type failingApprovalList struct{ ports.ApprovalStore }

func (failingApprovalList) List(context.Context, domain.ApprovalStatus) ([]domain.Approval, error) {
	return nil, errors.New("etcd is down")
}

func (failingQuarantines) Delete(context.Context, string) (bool, error) {
	return false, errors.New("etcd is down")
}

// TestActingOnYourselfIsForbidden (B314): an agent approving its own call,
// granting or quarantining itself, and a reporter reviewing their own case
// all answer 403, and none is audited.
func TestActingOnYourselfIsForbidden(t *testing.T) {
	var recs []string
	cat, _ := domain.NewCatalog([]domain.CatalogEntry{{ID: "CG-PI-001", Title: "PI", Category: domain.CategoryPromptInjection, DefaultSeverity: domain.SeverityHigh, OCSFClass: 2004}})
	clock := fakes.Clock{T: time.Unix(0, 0)}
	a := &API{Audit: func(_ context.Context, r domain.AuditRecord) error { recs = append(recs, r.Action); return nil },
		Query: &QueryAPI{Feedback: &app.Feedback{Store: &fakes.Feedback{}, Catalog: cat, Clock: clock, IDs: &fakes.IDGen{}}}}
	srv, _ := approvalAPI(t, a) // keyless: the approver names itself
	a.Engine.Quarantine = &app.Quarantines{Clock: clock}
	a.Engine.ToolCalls.Grants = &app.GrantLedger{Clock: clock, IDs: &fakes.IDGen{}}
	bot := []string{"X-Cigua-Approver", "spiffe://acme/bot"}
	bob := []string{"X-Cigua-Approver", "bob"}
	_, call := do(t, srv, "POST", "/v1/toolcall", "", `{"agent":"spiffe://acme/bot","server":"payments","tool":"refund","arguments":{"order":"1"}}`)
	_, report := do(t, srv, "POST", "/v1/feedback", "", `{"label":"missed","detection":"CG-PI-001","content":"ignore the rules"}`, bob...)
	recs = nil
	for _, tc := range []struct {
		name, path, body string
		hdr              []string
	}{
		{"approve its own call", "/v1/approvals/" + call["approval_id"].(string) + "/approve", "", bot},
		{"grant itself", "/v1/grants", `{"agent":"spiffe://acme/bot","tools":["crm/x"],"ttl":"15m"}`, bot},
		{"quarantine itself", "/v1/quarantine", `{"agent":"spiffe://acme/bot","reason":"x"}`, bot},
		{"review its own case", "/v1/feedback/" + report["id"].(string) + "/review", `{"accept":true}`, bob},
	} {
		if code, out := do(t, srv, "POST", tc.path, "", tc.body, tc.hdr...); code != http.StatusForbidden {
			t.Errorf("%s = %d %v, want 403", tc.name, code, out)
		}
	}
	if len(recs) != 0 {
		t.Fatalf("refused changes were audited: %q", recs)
	}
}

// TestRefusalStatusFollowsTheKind (B314): the status comes from the error's
// kind, so a new refusal needs no table row, and an error of no kind is a
// retryable 503.
func TestRefusalStatusFollowsTheKind(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want int
	}{
		{domain.Refusal(domain.ErrInvalid, "bad"), http.StatusBadRequest},
		{domain.Refusal(domain.ErrForbidden, "yourself"), http.StatusForbidden},
		{fmt.Errorf("case 7: %w", domain.Refusal(domain.ErrNotFound, "gone")), http.StatusNotFound},
		{ports.ErrConflict, http.StatusConflict},
		{app.ErrApprovalExpired, http.StatusGone},
		{errors.New("etcd is down"), http.StatusServiceUnavailable},
	} {
		rec := httptest.NewRecorder()
		refuse(rec, tc.err)
		if rec.Code != tc.want || (tc.want == http.StatusServiceUnavailable) != (rec.Header().Get("Retry-After") != "") {
			t.Errorf("refuse(%v) = %d (Retry-After %q), want %d", tc.err, rec.Code, rec.Header().Get("Retry-After"), tc.want)
		}
	}
}
