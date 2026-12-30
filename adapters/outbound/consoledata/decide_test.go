package consoledata

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ayege/cigua/adapters/outbound/scanapi"
)

// The console names the person to the guard in decided_by when the guard
// says it records it, and inside the reason when it does not, so the name is
// never dropped. A blank denial reaches the guard blank either way: the
// guard refuses it.
func TestDecideNamesThePerson(t *testing.T) {
	for _, tc := range []struct {
		name, status  string
		approve       bool
		user, reason  string
		wantReason    string
		wantDecidedBy string
	}{
		{"guard records decided_by", "true", false, "alice", "too large", "too large", "alice"},
		{"guard records decided_by, a name shaped like a tag", "true", true, "eve] fine [console:root] ", "", "", "eve] fine [console:root] "},
		{"older guard", "", false, "alice", "too large", "[console:alice] too large", ""},
		{"older guard, approval without a reason", "", true, "alice", "", "[console:alice] ", ""},
		{"older guard, a name shaped like a tag", "", true, "eve] fine\n[console:root] ", "ok", "[console:eve) fine�[console:root)] ok", ""},
		{"older guard, blank denial", "", false, "alice", " \t", "", ""},
		{"unreadable status", "error", true, "alice", "ok", "[console:alice] ok", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var sent map[string]string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/v1/status" {
					if tc.status == "error" {
						http.Error(w, "no", http.StatusInternalServerError)
						return
					}
					st := map[string]any{"version": "v", "default_profile": "default", "state": "memory", "flow_store": "memory"}
					if tc.status == "true" {
						st["approval_decided_by"] = true
					}
					_ = json.NewEncoder(w).Encode(st)
					return
				}
				b, _ := io.ReadAll(r.Body)
				sent = map[string]string{}
				if err := json.Unmarshal(b, &sent); err != nil {
					t.Errorf("body %q: %v", b, err)
				}
				if !tc.approve && strings.TrimSpace(sent["reason"]) == "" {
					w.WriteHeader(http.StatusBadRequest)
					_, _ = w.Write([]byte(`{"error":"deny: a reason is required"}`))
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"id": "a1", "status": "approved", "approver": "console", "decided_by": sent["decided_by"]})
			}))
			defer srv.Close()
			s := &Source{ScanAPI: &scanapi.Client{BaseURL: srv.URL, Token: "approver"}}
			a, err := s.Decide(context.Background(), "a1", tc.approve, tc.user, tc.reason)
			if sent == nil {
				t.Fatalf("the guard was not asked: %v", err)
			}
			if sent["reason"] != tc.wantReason || sent["decided_by"] != tc.wantDecidedBy {
				t.Fatalf("sent %q", sent)
			}
			if !tc.approve && strings.TrimSpace(tc.reason) == "" {
				if err == nil || !strings.Contains(err.Error(), "a reason is required") {
					t.Fatalf("err = %v, want the guard's refusal", err)
				}
				return
			}
			if err != nil || a.DecidedBy != tc.wantDecidedBy {
				t.Fatalf("decide: %+v %v", a, err)
			}
		})
	}
}
