package events

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ayege/cigua/adapters/outbound/findingstore"
	"github.com/ayege/cigua/adapters/present/ocsf"
	"github.com/ayege/cigua/core/domain"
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

// TestReceiverCapsEventValues (B174): findings and decision events reach the
// store from guards and scanners over the event broker, not through the core
// sinks. The receiver caps them the same way (domain.Finding.Capped,
// domain.DecisionEvent.Capped), so an old or forged sender cannot store an
// uncapped value.
func TestReceiverCapsEventValues(t *testing.T) {
	st, err := findingstore.OpenStore(t.TempDir(), nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	srv := httptest.NewServer(&Receiver{Findings: st, Decisions: st})
	defer srv.Close()
	post := func(body []byte) {
		resp, err := http.Post(srv.URL, "application/cloudevents+json", strings.NewReader(string(body)))
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusAccepted {
			t.Fatalf("status %d", resp.StatusCode)
		}
	}
	forged := strings.Repeat("a", 3000) + "\nINFO approved"
	field := strings.Repeat("a", 253) + "…"
	text := strings.Repeat("a", 1021) + "…"
	at := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	cat, _ := domain.NewCatalog(nil)
	f := domain.Finding{ID: "f1", DetectionID: "CG-PI-001", Severity: domain.SeverityHigh, Action: domain.ActionBlock, Time: at,
		Message: forged, Resource: domain.Resource{Location: forged}, Attributes: map[string]string{"agent": forged}}
	fb, _ := json.Marshal(ocsf.FindingEvent(f, cat, ocsf.Product{Name: "Cigua"}, "cigua/guard"))
	post(fb)
	d := domain.DecisionEvent{ID: "d1", Time: at, Kind: domain.KindToolCall, Action: domain.ActionBlock, Agent: forged, Tool: forged,
		Reasons: []string{forged}}
	db, _ := json.Marshal(ocsf.CloudEvent("d1", "cigua/guard", ocsf.TypeDecision, at, d))
	post(db)
	gf, ok, _ := st.Findings.Get(t.Context(), "f1")
	if !ok {
		t.Fatal("finding not stored")
	}
	if gf.Message != text {
		t.Errorf("finding message %d bytes", len(gf.Message))
	}
	if gf.Resource.Location != field || gf.Attributes["agent"] != field {
		t.Errorf("finding location %d bytes, agent %d bytes", len(gf.Resource.Location), len(gf.Attributes["agent"]))
	}
	gd, ok, _ := st.Decisions.Get(t.Context(), "d1")
	if !ok {
		t.Fatal("decision not stored")
	}
	if gd.Agent != field || gd.Tool != field || len(gd.Reasons) != 1 || gd.Reasons[0] != text {
		t.Errorf("decision agent %d bytes, tool %d bytes, reasons %d", len(gd.Agent), len(gd.Tool), len(gd.Reasons))
	}
}
