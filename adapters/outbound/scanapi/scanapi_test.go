package scanapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ayege/cigua/core/domain"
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

func TestAlertsAndSuppressions(t *testing.T) {
	alerting := true
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case !alerting:
			w.WriteHeader(http.StatusNotFound)
		case r.URL.Path == "/v1/alerts":
			_, _ = w.Write([]byte(`{"rules":[{"name":"pi-burst","view":"prompt-injection","threshold":5,"window":"10m0s","severity":"high","channels":["slack"],"last_fired":"2026-12-01T10:00:00Z"}]}`))
		case r.URL.Path == "/v1/suppressions":
			_, _ = w.Write([]byte(`{"suppressions":[{"id":"s1","collection":"findings","query":"agent:x","reason":"test","by":"amy","expires":"2026-12-03T00:00:00Z","active":true}]}`))
		}
	}))
	defer srv.Close()
	c := &Client{BaseURL: srv.URL}
	rs, err := c.Alerts(context.Background())
	if err != nil || len(rs) != 1 || rs[0].Threshold != 5 || rs[0].LastFired.IsZero() || rs[0].Channels[0] != "slack" {
		t.Fatalf("alerts: %v %+v", err, rs)
	}
	ss, err := c.Suppressions(context.Background())
	if err != nil || len(ss) != 1 || !ss[0].Active || ss[0].By != "amy" || ss[0].Expires.IsZero() {
		t.Fatalf("suppressions: %v %+v", err, ss)
	}
	alerting = false
	if _, err := c.Alerts(context.Background()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a 404 must wrap ErrNotFound: %v", err)
	}
}
