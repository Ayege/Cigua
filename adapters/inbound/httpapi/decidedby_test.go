package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/ayege/cigua/core/domain"
)

// A decision may name the person who made it through the key. The name is
// recorded beside the key's principal, never in place of it, and nothing in
// the name can write another field of the record.
func TestDecisionRecordsDecidedBy(t *testing.T) {
	var recs []domain.AuditRecord
	a := &API{Principals: ParsePrincipals("bot=apptok@spiffe://acme/*", "console=atok"),
		Audit: func(_ context.Context, r domain.AuditRecord) error { recs = append(recs, r.Capped()); return nil }}
	srv, appr := approvalAPI(t, a)
	hold := func(order string) string {
		t.Helper()
		_, out := do(t, srv, "POST", "/v1/toolcall", "apptok", `{"agent":"spiffe://acme/bot","server":"payments","tool":"refund","arguments":{"order":"`+order+`"}}`)
		id, _ := out["approval_id"].(string)
		if id == "" {
			t.Fatalf("no approval: %v", out)
		}
		return id
	}
	hostile := "eve] approver=root\n{\"approver\":\"root\"}\x1b[2J\u2028"
	body, err := json.Marshal(map[string]string{"decided_by": "  " + hostile + " ", "reason": "checked"})
	if err != nil {
		t.Fatal(err)
	}
	id := hold("1")
	code, out := do(t, srv, "POST", "/v1/approvals/"+id+"/deny", "atok", string(body))
	if code != http.StatusOK {
		t.Fatalf("deny = %d %v", code, out)
	}
	name, _ := out["decided_by"].(string)
	if !strings.HasPrefix(name, "eve] approver=root") || strings.ContainsAny(name, "\n\x1b\u2028") {
		t.Fatalf("decided_by = %q, want the name with no control characters", name)
	}
	if out["approver"] != "console" || out["reason"] != "checked" {
		t.Fatalf("the name wrote another field: %v", out)
	}
	x, _, _ := appr.Store.Get(context.Background(), id)
	if x.Approver != "console" || x.DecidedBy != name || x.Reason != "checked" {
		t.Fatalf("stored approval = %+v", x)
	}
	if len(recs) != 1 || recs[0].Actor != "console" || recs[0].Detail["decided_by"] != name || recs[0].Detail["reason"] != "checked" || len(recs[0].Detail) != 2 {
		t.Fatalf("audit records = %+v", recs)
	}

	// A named approval needs no reason, and the reason the call was held
	// for does not become the person's.
	id = hold("2")
	if code, out = do(t, srv, "POST", "/v1/approvals/"+id+"/approve", "atok", `{"decided_by":"alice"}`); code != http.StatusOK {
		t.Fatalf("approve = %d %v", code, out)
	}
	if out["decided_by"] != "alice" || out["reason"] != "" {
		t.Fatalf("approval without a reason = %v", out)
	}

	// Naming a person does not stand in for the reason of a denial.
	id, n := hold("3"), len(recs)
	for _, body := range []string{`{"decided_by":"alice"}`, `{"decided_by":"alice","reason":" \n"}`} {
		if code, out = do(t, srv, "POST", "/v1/approvals/"+id+"/deny", "atok", body); code != http.StatusBadRequest || !strings.Contains(out["error"].(string), "a reason is required") {
			t.Fatalf("deny %s = %d %v", body, code, out)
		}
	}
	if len(recs) != n {
		t.Fatalf("a refused denial was audited: %+v", recs[n:])
	}
	if x, _, _ = appr.Store.Get(context.Background(), id); x.Status != domain.ApprovalPending || x.DecidedBy != "" {
		t.Fatalf("a refused denial was stored: %+v", x)
	}

	// Without a name nothing changes: no decided_by anywhere.
	if code, out = do(t, srv, "POST", "/v1/approvals/"+id+"/approve", "atok", `{}`); code != http.StatusOK || out["decided_by"] != nil {
		t.Fatalf("approve without a name = %d %v", code, out)
	}
	if _, ok := recs[len(recs)-1].Detail["decided_by"]; ok {
		t.Fatalf("audit detail names nobody: %+v", recs[len(recs)-1])
	}
}
