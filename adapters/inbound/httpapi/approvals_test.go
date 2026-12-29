package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
	"github.com/ayege/cigua/core/ports/fakes"
)

// A key bound to an identity pattern sees and decides only the approvals of
// the agents it is bound to.
func TestApprovalsAreLimitedToTheKeysAgents(t *testing.T) {
	srv, appr := approvalAPI(t, &API{Principals: ParsePrincipals(
		"acme=acmetok@spiffe://acme/*,other=othertok@spiffe://other/*,any=anytok",
		"alice=atok,carol=ctok@spiffe://other/*")})
	code, out := do(t, srv, "POST", "/v1/toolcall", "acmetok",
		`{"agent":"spiffe://acme/bot","server":"payments","tool":"refund","arguments":{"order":"A-10377","iban":"DE00 1234"}}`)
	id, _ := out["approval_id"].(string)
	if code != http.StatusOK || id == "" {
		t.Fatalf("tool call: %d %v", code, out)
	}
	for token, want := range map[string]int{"acmetok": 1, "anytok": 1, "atok": 1, "othertok": 0, "ctok": 0} {
		for _, path := range []string{"/v1/approvals", "/v1/approvals?status=pending"} {
			code, out := do(t, srv, "GET", path, token, "")
			list, _ := out["approvals"].([]any)
			if code != http.StatusOK || len(list) != want {
				raw, _ := json.Marshal(out)
				t.Errorf("GET %s with %s = %d with %d approvals, want %d: %s", path, token, code, len(list), want, raw)
			}
			if raw, _ := json.Marshal(out); want == 0 && strings.Contains(string(raw), "A-10377") {
				t.Errorf("GET %s with %s shows another agent's arguments: %s", path, token, raw)
			}
		}
	}
	// An approver bound to other agents cannot decide it, or learn that it exists.
	for _, d := range []string{"approve", "deny"} {
		if code, out := do(t, srv, "POST", "/v1/approvals/"+id+"/"+d, "ctok", `{}`); code != http.StatusNotFound {
			t.Fatalf("%s outside the key's agents = %d %v, want 404", d, code, out)
		}
	}
	if a, _, _ := appr.Store.Get(context.Background(), id); a.Status != domain.ApprovalPending {
		t.Fatalf("a refused decision changed the approval to %s", a.Status)
	}
	if code, out := do(t, srv, "POST", "/v1/approvals/"+id+"/approve", "atok", `{}`); code != http.StatusOK {
		t.Fatalf("an approver for every agent: %d %v", code, out)
	}
}

// brokenApprovals fails every read and write, or only the writes.
type brokenApprovals struct {
	ports.ApprovalStore
	read, write error
}

func (s brokenApprovals) Get(ctx context.Context, id string) (domain.Approval, bool, error) {
	if s.read != nil {
		return domain.Approval{}, false, s.read
	}
	return s.ApprovalStore.Get(ctx, id)
}

func (s brokenApprovals) Update(context.Context, domain.Approval) error { return s.write }

// landedThenTimedOut stores every update, then fails it as a timeout would
// after the write reached the store.
type landedThenTimedOut struct{ ports.ApprovalStore }

func (s landedThenTimedOut) Update(ctx context.Context, a domain.Approval) error {
	if err := s.ApprovalStore.Update(ctx, a); err != nil {
		return err
	}
	return context.DeadlineExceeded
}

// A refused decision answers with what happened and leaves no audit record
// of a decision; the record of a decision that was stored names its outcome.
func TestDecideApprovalStatusAndAudit(t *testing.T) {
	var recs []domain.AuditRecord
	a := &API{Principals: ParsePrincipals("bot=apptok@spiffe://acme/*", "alice=atok"),
		Audit: func(_ context.Context, r domain.AuditRecord) error { recs = append(recs, r); return nil }}
	srv, appr := approvalAPI(t, a)
	mem := appr.Store
	request := func(order string) string {
		t.Helper()
		_, out := do(t, srv, "POST", "/v1/toolcall", "apptok", `{"agent":"spiffe://acme/bot","server":"payments","tool":"refund","arguments":{"order":"`+order+`"}}`)
		id, _ := out["approval_id"].(string)
		if id == "" {
			t.Fatalf("no approval for %s: %v", order, out)
		}
		return id
	}
	decide := func(id, decision string) (int, string) {
		t.Helper()
		req, _ := http.NewRequest("POST", srv.URL+"/v1/approvals/"+id+"/"+decision, strings.NewReader(`{"reason":"checked"}`))
		req.Header.Set("Authorization", "Bearer atok")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		return resp.StatusCode, resp.Header.Get("Retry-After")
	}
	actions := func() string {
		var out []string
		for _, r := range recs {
			out = append(out, r.Action+" "+r.Subject+" by "+r.Actor)
		}
		return strings.Join(out, "; ")
	}

	stale := request("stale")
	appr.Clock = fakes.Clock{T: time.Unix(0, 0).Add(2 * time.Hour)}
	if code, _ := decide(stale, "approve"); code != http.StatusGone {
		t.Errorf("deciding an expired approval = %d, want 410", code)
	}
	if code, _ := decide("no-such-id", "approve"); code != http.StatusNotFound {
		t.Errorf("deciding an unknown id = %d, want 404", code)
	}
	first, second := request("first"), request("second")
	appr.Store = brokenApprovals{ApprovalStore: mem, read: errors.New("etcd is down")}
	if code, retry := decide(first, "approve"); code != http.StatusServiceUnavailable || retry == "" {
		t.Errorf("deciding while the store fails = %d with Retry-After %q, want 503 and a Retry-After", code, retry)
	}
	appr.Store = mem
	if got := actions(); got != "" {
		t.Errorf("refused decisions were audited as decisions: %s", got)
	}

	if code, _ := decide(first, "approve"); code != http.StatusOK {
		t.Fatalf("approve = %d", code)
	}
	if code, _ := decide(second, "deny"); code != http.StatusOK {
		t.Fatalf("deny = %d", code)
	}
	want := "approval.approve " + first + " by alice; approval.deny " + second + " by alice"
	if got := actions(); got != want {
		t.Errorf("audit records = %q, want %q", got, want)
	}
	if code, _ := decide(first, "deny"); code != http.StatusConflict {
		t.Errorf("deciding a decided approval = %d, want 409", code)
	}
	if got := actions(); got != want {
		t.Errorf("a refused second decision was audited: %q", got)
	}

	// A decision that loses to another writer after its record was written
	// is followed by a record that says so.
	recs = nil
	third := request("third")
	appr.Store = brokenApprovals{ApprovalStore: mem, write: ports.ErrConflict}
	if code, _ := decide(third, "approve"); code != http.StatusConflict {
		t.Errorf("a version conflict = %d, want 409", code)
	}
	appr.Store = mem
	if got, want := actions(), "approval.approve "+third+" by alice; approval.approve.refused "+third+" by alice"; got != want {
		t.Errorf("audit records of a lost decision = %q, want %q", got, want)
	}

	// A write whose outcome is unknown (here: stored, then a timeout) is
	// never recorded as refused.
	recs = nil
	fourth := request("fourth")
	appr.Store = landedThenTimedOut{mem}
	code, _ := decide(fourth, "approve")
	appr.Store = mem
	if code != http.StatusServiceUnavailable {
		t.Errorf("a write with an unknown outcome = %d, want 503", code)
	}
	if got, want := actions(), "approval.approve "+fourth+" by alice; approval.approve.unknown "+fourth+" by alice"; got != want {
		t.Errorf("audit records of a write with an unknown outcome = %q, want %q", got, want)
	}
	if x, _, _ := mem.Get(context.Background(), fourth); x.Status != domain.ApprovalApproved {
		t.Fatalf("the decision that reached the store is %s", x.Status)
	}

	// A decision that cannot be audited is not made.
	a.Audit = func(context.Context, domain.AuditRecord) error { return errors.New("disk full") }
	if code, _ := decide(third, "approve"); code != http.StatusServiceUnavailable {
		t.Errorf("an unaudited decision = %d, want 503", code)
	}
	if x, _, _ := mem.Get(context.Background(), third); x.Status != domain.ApprovalPending {
		t.Errorf("an unaudited decision was stored: %s", x.Status)
	}
}

// On a keyless local API the approver names itself; the agent may not.
func TestAgentCannotApproveItsOwnCallOverHTTP(t *testing.T) {
	srv, appr := approvalAPI(t, &API{})
	_, out := do(t, srv, "POST", "/v1/toolcall", "", `{"agent":"spiffe://acme/bot","server":"payments","tool":"refund","arguments":{"order":"o1"}}`)
	id, _ := out["approval_id"].(string)
	if code, out := do(t, srv, "POST", "/v1/approvals/"+id+"/approve", "", `{}`, "X-Cigua-Approver", "spiffe://acme/bot"); code != http.StatusForbidden {
		t.Fatalf("self-approval = %d %v, want 403", code, out)
	}
	if x, _, _ := appr.Store.Get(context.Background(), id); x.Status != domain.ApprovalPending {
		t.Fatalf("self-approval was stored: %s", x.Status)
	}
}

// One approval allows one of many identical tool calls sent at once.
func TestApprovedToolCallPassesOnceUnderConcurrentRequests(t *testing.T) {
	const rounds, parallel = 40, 16
	srv, _ := approvalAPI(t, &API{Principals: ParsePrincipals("bot=apptok@spiffe://acme/*", "alice=atok")})
	for r := 0; r < rounds; r++ {
		call := fmt.Sprintf(`{"agent":"spiffe://acme/bot","server":"payments","tool":"refund","arguments":{"order":"o%d"}}`, r)
		code, out := do(t, srv, "POST", "/v1/toolcall", "apptok", call)
		if code != http.StatusOK || out["action"] != "require_approval" {
			t.Fatalf("first call: %d %v", code, out)
		}
		id, _ := out["approval_id"].(string)
		if code, _ := do(t, srv, "POST", "/v1/approvals/"+id+"/approve", "atok", `{}`); code != http.StatusOK {
			t.Fatalf("approve: %d", code)
		}
		var allowed int64
		var wg sync.WaitGroup
		start := make(chan struct{})
		for i := 0; i < parallel; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				if _, out := do(t, srv, "POST", "/v1/toolcall", "apptok", call); out["action"] == "allow" {
					atomic.AddInt64(&allowed, 1)
				}
			}()
		}
		close(start)
		wg.Wait()
		if allowed != 1 {
			t.Fatalf("round %d: one approval allowed %d calls, want exactly 1", r, allowed)
		}
	}
}

// A tool call sent again, as a client's retry of a request the guard had
// already handled, waits for the same approval, not a second one.
func TestResentToolCallWaitsForTheSameApproval(t *testing.T) {
	srv, _ := approvalAPI(t, &API{Principals: ParsePrincipals("bot=apptok@spiffe://acme/*", "alice=atok")})
	call := `{"agent":"spiffe://acme/bot","server":"payments","tool":"refund","arguments":{"order":"o1"}}`
	var ids []any
	for range 2 {
		code, out := do(t, srv, "POST", "/v1/toolcall", "apptok", call)
		if code != http.StatusOK || out["action"] != "require_approval" || out["approval_id"] == "" {
			t.Fatalf("tool call: %d %v", code, out)
		}
		ids = append(ids, out["approval_id"])
	}
	if ids[0] != ids[1] {
		t.Fatalf("a resent call asked for a second approval: %v", ids)
	}
	if _, out := do(t, srv, "GET", "/v1/approvals?status=pending", "atok", ""); len(out["approvals"].([]any)) != 1 {
		t.Fatalf("pending approvals: %v", out)
	}
}

// GET /v1/approvals/{id} answers one approval, with its session, to the keys
// that may see it; another agent's approval is not found, as an unknown id.
func TestGetApprovalByID(t *testing.T) {
	srv, _ := approvalAPI(t, &API{Principals: ParsePrincipals("acme=acmetok@spiffe://acme/*,other=othertok@spiffe://other/*", "alice=atok")})
	code, out := do(t, srv, "POST", "/v1/toolcall", "acmetok",
		`{"agent":"spiffe://acme/bot","session":"task-7","server":"payments","tool":"refund","arguments":{"order":"A-1"}}`)
	id, _ := out["approval_id"].(string)
	if code != http.StatusOK || id == "" {
		t.Fatalf("tool call: %d %v", code, out)
	}
	for token, want := range map[string]int{"acmetok": 200, "atok": 200, "othertok": 404} {
		code, out := do(t, srv, "GET", "/v1/approvals/"+id, token, "")
		if code != want {
			t.Errorf("GET with %s = %d %v, want %d", token, code, out, want)
		}
		if want == 200 && (out["id"] != id || out["session"] != "task-7" || out["status"] != "pending") {
			t.Errorf("GET with %s = %v", token, out)
		}
		if want != 200 {
			continue
		}
		why, _ := out["explanation"].(map[string]any)
		held, _ := out["held"].(map[string]any)
		if why["recorded"] != true || why["rule"] == "" || why["effect"] == "" || held == nil {
			t.Errorf("GET with %s: explanation = %v", token, why)
		}
	}
	if code, _ := do(t, srv, "GET", "/v1/approvals/no-such-id", "atok", ""); code != http.StatusNotFound {
		t.Fatalf("unknown id = %d, want 404", code)
	}
}
