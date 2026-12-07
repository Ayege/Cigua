package console

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// TestDecisionLogCapsRequestValues (B174): the console logs every approval
// decision with the approval id from the URL path and the approver's name
// from the identity header. Both are capped by domain.CapField. The reason
// is cut at 500 bytes on a UTF-8 boundary, not inside a character.
func TestDecisionLogCapsRequestValues(t *testing.T) {
	d := newFake()
	s, h := newServer(t, d, Auth{IdentityHeader: "X-User", GroupsHeader: "X-Groups", ApproverGroups: []string{"sec"}})
	var buf bytes.Buffer
	s.Log = slog.New(slog.NewJSONHandler(&buf, nil))
	name := strings.Repeat("n", 1000)
	id := strings.Repeat("i", 3000)
	reason := strings.Repeat("é", 300) // 600 bytes
	w := do(h, "POST", "/approvals/"+id+"/deny", url.Values{"csrf": {s.csrf(user{Name: name})}, "reason": {reason}},
		map[string]string{"X-User": name, "X-Groups": "sec"})
	if w.Code != http.StatusSeeOther || len(d.decided) != 1 {
		t.Fatalf("decision: %d %v", w.Code, d.decided)
	}
	// 497 bytes leave room for "…": 248 two-byte characters, then "…".
	if want := id + "|deny|" + name + "|" + strings.Repeat("é", 248) + "…"; d.decided[0] != want {
		t.Fatalf("decided reason %q", d.decided[0][len(id)+len(name)+7:])
	}
	var rec map[string]any
	if err := json.Unmarshal(buf.Bytes(), &rec); err != nil {
		t.Fatalf("log %q: %v", buf.String(), err)
	}
	if got, want := rec["approval"], strings.Repeat("i", 253)+"…"; got != want {
		t.Errorf("approval %q", got)
	}
	if got, want := rec["user"], strings.Repeat("n", 253)+"…"; got != want {
		t.Errorf("user %q", got)
	}
}
