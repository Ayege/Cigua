package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports/fakes"
)

func send(t *testing.T, srv *httptest.Server, method, path, tok, body string) (int, map[string]any) {
	t.Helper()
	req, _ := http.NewRequest(method, srv.URL+path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	return resp.StatusCode, m
}

func TestSuppressionRoutes(t *testing.T) {
	now := qat.Add(time.Hour)
	clock := &fakes.Clock{T: now}
	sup := &app.Suppressions{Store: &fakes.Suppressions{}, Clock: clock, IDs: &fakes.IDGen{},
		FindingFields: app.FindingFields(nil), DecisionFields: app.DecisionFields()}
	alerts := &app.Alerts{FindingFields: sup.FindingFields, DecisionFields: sup.DecisionFields, Clock: clock,
		Rules: []domain.AlertRule{{Name: "pi", View: "crit", Window: 10 * time.Minute, Channels: []string{"ops"}}}}
	var audited []string
	auditDown := false
	api := &API{Principals: ParsePrincipals("bot=apptok", "alice=atok", "soc=qtok"),
		Audit: func(_ context.Context, rec domain.AuditRecord) error {
			if auditDown {
				return errors.New("down")
			}
			audited = append(audited, rec.Actor+" "+rec.Action)
			return nil
		},
		Query: &QueryAPI{Suppressions: sup, Alerts: alerts, Now: clock.Now}}
	srv := httptest.NewServer(api.Handler())
	defer srv.Close()

	body := `{"collection":"findings","query":"agent:spiffe://acme/noisy","reason":"load test","ttl":"2h"}`
	for _, tok := range []string{"apptok", "qtok"} {
		if code, _ := send(t, srv, http.MethodPost, "/v1/suppressions", tok, body); code != http.StatusForbidden {
			t.Fatalf("%s may not suppress: %d", tok, code)
		}
	}
	if code, m := send(t, srv, http.MethodPost, "/v1/suppressions", "atok", `{"collection":"findings","query":"agent:x","reason":"r","ttl":"999h"}`); code != http.StatusBadRequest {
		t.Fatalf("too long a ttl: %d %v", code, m)
	}
	code, m := send(t, srv, http.MethodPost, "/v1/suppressions", "atok", body)
	if code != http.StatusCreated || m["by"] != "alice" || m["expires"] != now.Add(2*time.Hour).Format(time.RFC3339) {
		t.Fatalf("create: %d %v", code, m)
	}
	id := m["id"].(string)
	code, m = send(t, srv, http.MethodGet, "/v1/suppressions", "qtok", "")
	if list := m["suppressions"].([]any); code != http.StatusOK || len(list) != 1 || list[0].(map[string]any)["active"] != true {
		t.Fatalf("list: %d %v", code, m)
	}
	code, m = send(t, srv, http.MethodGet, "/v1/alerts", "qtok", "")
	if rules := m["rules"].([]any); code != http.StatusOK || len(rules) != 1 || rules[0].(map[string]any)["window"] != "10m0s" {
		t.Fatalf("alerts: %d %v", code, m)
	}
	auditDown = true
	if code, _ := send(t, srv, http.MethodDelete, "/v1/suppressions/"+id, "atok", ""); code != http.StatusServiceUnavailable {
		t.Fatalf("an unaudited removal is refused: %d", code)
	}
	auditDown = false
	if code, _ := send(t, srv, http.MethodDelete, "/v1/suppressions/"+id, "atok", ""); code != http.StatusOK {
		t.Fatalf("remove: %d", code)
	}
	if code, _ := send(t, srv, http.MethodDelete, "/v1/suppressions/"+id, "atok", ""); code != http.StatusNotFound {
		t.Fatalf("remove twice: %d", code)
	}
	// The refused second removal is not in the log (B129).
	if strings.Join(audited, ",") != "alice suppression.create,alice suppression.remove" {
		t.Fatalf("audit: %v", audited)
	}
}
