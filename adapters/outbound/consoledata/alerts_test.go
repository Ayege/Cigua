package consoledata

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ayege/cigua/adapters/inbound/console"
	"github.com/ayege/cigua/adapters/outbound/scanapi"
)

func TestAlertsAndSuppressions(t *testing.T) {
	if _, err := (&Source{}).Alerts(context.Background()); !errors.Is(err, console.ErrNotConfigured) {
		t.Fatalf("no store: %v", err)
	}
	alerting := true
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case !alerting:
			w.WriteHeader(http.StatusNotFound)
		case r.URL.Path == "/v1/alerts":
			_, _ = w.Write([]byte(`{"rules":[{"name":"r","view":"v","window":"10m0s","threshold":0}]}`))
		default:
			_, _ = w.Write([]byte(`{"suppressions":[{"id":"s1","collection":"findings","query":"agent:x","active":true}]}`))
		}
	}))
	defer srv.Close()
	s := &Source{Store: &scanapi.Client{BaseURL: srv.URL}}
	rs, err := s.Alerts(context.Background())
	if err != nil || len(rs) != 1 || rs[0].Threshold != 1 {
		t.Fatalf("rules (threshold defaults to 1): %v %+v", err, rs)
	}
	ss, err := s.Suppressions(context.Background())
	if err != nil || len(ss) != 1 || !ss[0].Active || ss[0].Query != "agent:x" {
		t.Fatalf("suppressions: %v %+v", err, ss)
	}
	alerting = false
	if _, err := s.Alerts(context.Background()); !errors.Is(err, console.ErrNoAlerting) {
		t.Fatalf("a store without alerting: %v", err)
	}
	if _, err := s.Suppressions(context.Background()); !errors.Is(err, console.ErrNoAlerting) {
		t.Fatalf("a store without alerting: %v", err)
	}
}

func TestSourcesNeverShowCredentials(t *testing.T) {
	s := &Source{ConfigDir: "cfg", Prometheus: "https://user:secret@prom:9090/?token=abc",
		Store: &scanapi.Client{BaseURL: "http://store", Token: "query-key-value"}, AuditDir: "s3://bucket/audit"}
	var b strings.Builder
	got := map[string]console.SourceInfo{}
	for _, x := range s.Sources() {
		got[x.Key] = x
		b.WriteString(x.Location + " " + x.Detail + "\n")
	}
	for _, leak := range []string{"secret", "abc", "query-key-value", "user"} {
		if strings.Contains(b.String(), leak) {
			t.Fatalf("source info leaks %q:\n%s", leak, b.String())
		}
	}
	if !got["config"].Configured || got["inventory"].Configured || !got["metrics"].Configured || got["metrics"].Location != "https://prom:9090/" ||
		got["store"].Detail != "key set" || got["scanapi"].Configured || !strings.Contains(got["audit"].Detail, "hash chain only") {
		t.Fatalf("sources: %+v", got)
	}
}
