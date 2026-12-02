package scanapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/thureon/thureon/core/domain"
)

func TestClient(t *testing.T) {
	var gotAuth, gotReason, gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth, gotPath = r.Header.Get("Authorization"), r.URL.Path
		switch {
		case r.Method == http.MethodGet:
			_, _ = w.Write([]byte(`{"approvals":[{"id":"a1","status":"pending","agent":"spiffe://x/a","server":"billing","tool":"refund","arguments":{"amount":480}}]}`))
		case strings.HasSuffix(r.URL.Path, "/approve"):
			var in map[string]string
			_ = json.NewDecoder(r.Body).Decode(&in)
			gotReason = in["reason"]
			_, _ = w.Write([]byte(`{"id":"a1","status":"approved","approver":"console"}`))
		default:
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"this API key cannot decide approvals"}`))
		}
	}))
	defer srv.Close()
	c := &Client{BaseURL: srv.URL, Token: "k"}
	as, err := c.Approvals(context.Background(), domain.ApprovalPending)
	if err != nil || len(as) != 1 || as[0].Tool != "refund" || gotAuth != "Bearer k" {
		t.Fatalf("list: %v %+v %q", err, as, gotAuth)
	}
	a, err := c.Decide(context.Background(), "a1", true, "ok")
	if err != nil || a.Status != domain.ApprovalApproved || gotReason != "ok" || gotPath != "/v1/approvals/a1/approve" {
		t.Fatalf("approve: %v %+v %q %q", err, a, gotReason, gotPath)
	}
	if _, err := c.Decide(context.Background(), "a1", false, ""); err == nil || !strings.Contains(err.Error(), "cannot decide") {
		t.Fatalf("server error must surface: %v", err)
	}
}
