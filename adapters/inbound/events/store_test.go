package events

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/cigua/cigua/adapters/outbound/findingstore"
	"github.com/cigua/cigua/adapters/present/ocsf"
	"github.com/cigua/cigua/core/domain"
)

func TestReceiverStoresFindingsAndDecisions(t *testing.T) {
	st, err := findingstore.OpenStore(t.TempDir(), nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	srv := httptest.NewServer(&Receiver{Findings: st, Decisions: st})
	defer srv.Close()
	post := func(body []byte) int {
		resp, err := http.Post(srv.URL, "application/cloudevents+json", strings.NewReader(string(body)))
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	at := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	cat, _ := domain.NewCatalog(nil)
	f := domain.Finding{ID: "f1", DetectionID: "CG-PI-001", Severity: domain.SeverityHigh, Action: domain.ActionBlock, Time: at, Attributes: map[string]string{}}
	fb, _ := json.Marshal(ocsf.FindingEvent(f, cat, ocsf.Product{Name: "Cigua"}, "cigua/guard"))
	if code := post(fb); code != http.StatusAccepted {
		t.Fatalf("finding event: %d", code)
	}
	d := domain.DecisionEvent{ID: "d1", Time: at, Kind: domain.KindToolCall, Action: domain.ActionBlock, Tool: "delete_all"}
	db, _ := json.Marshal(ocsf.CloudEvent("d1", "cigua/guard", ocsf.TypeDecision, at, d))
	if code := post(db); code != http.StatusAccepted {
		t.Fatalf("decision event: %d", code)
	}
	bad, _ := json.Marshal(ocsf.CloudEvent("x", "cigua/guard", ocsf.TypeDecision, at, map[string]any{"Kind": "x"}))
	if code := post(bad); code != http.StatusBadRequest {
		t.Fatalf("a malformed event must be a 400 (no retry), got %d", code)
	}
	if _, ok, _ := st.Findings.Get(t.Context(), "f1"); !ok {
		t.Fatal("finding not stored")
	}
	if got, ok, _ := st.Decisions.Get(t.Context(), "d1"); !ok || got.Tool != "delete_all" {
		t.Fatal("decision not stored")
	}
}
