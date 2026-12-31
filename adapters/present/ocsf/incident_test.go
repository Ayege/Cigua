package ocsf

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
)

// Made-up records: an agent reads a ticket with an injection, then flow
// control holds its refund.
func incidentInput() app.GraphInput {
	const agent = "spiffe://prod.example/ns/agents/sa/invoice-agent"
	t0 := time.Date(2030, 1, 2, 10, 0, 0, 0, time.UTC)
	return app.GraphInput{
		Assets: []domain.Asset{{ID: "skill-1", Kind: domain.AssetSkill, Name: "pdf-tools", Digest: "sha256:abc"}},
		Findings: []domain.Finding{
			{ID: "f-pi", DetectionID: "CG-PI-003", Title: "Indirect prompt injection", Severity: domain.SeverityHigh, Time: t0, Evidence: "ignore previous instructions",
				Resource: domain.Resource{Kind: "content", Digest: "sha256:abc"}, Attributes: map[string]string{"spiffe_id": agent, "session": "s-1", "request_id": "r-1"}},
		},
		Decisions: []domain.DecisionEvent{
			{ID: "d-read", Time: t0, Kind: domain.KindInspection, Action: domain.ActionFlag, Agent: agent, Session: "s-1", SessionSource: domain.SessionFromGateway,
				RequestID: "r-1", Provenance: "untrusted", Detections: []domain.DetectionID{"CG-PI-003"}},
			{ID: "d-call", Time: t0.Add(time.Minute), Kind: domain.KindToolCall, Action: domain.ActionRequireApproval, Control: domain.ControlFlow, Agent: agent,
				Session: "s-1", SessionSource: domain.SessionFromGateway, Tool: "refund", ToolClass: domain.ClassPrivileged, Untrusted: true, ApprovalID: "ap-1"},
		},
		Approvals: []domain.Approval{{ID: "ap-1", Agent: agent, Tool: "refund", Status: domain.ApprovalApproved, DecidedBy: "amy", Created: t0.Add(time.Minute),
			Arguments: map[string]any{"account": "SECRET-ACCT-991"},
			Held:      &domain.HoldDetail{Arguments: []domain.ArgSource{{Name: "account", Sources: []domain.ContentSource{{Kind: domain.SourceToolResult, Tool: "read_ticket", RequestID: "r-1"}}}}}}},
	}
}

func TestIncidentEventIsOCSF2005(t *testing.T) {
	in := incidentInput()
	cat, err := domain.NewCatalog([]domain.CatalogEntry{{ID: "CG-PI-003", Category: "prompt_injection", DefaultSeverity: domain.SeverityHigh, OCSFClass: 2004,
		ATLAS: []string{"AML.T0051.001", "AML.T0053"}, ATLASVersion: "2026.11"}})
	if err != nil {
		t.Fatal(err)
	}
	in.Catalog = cat
	c := app.Correlate(in)
	if len(c.Incidents) != 1 {
		t.Fatalf("incidents = %d", len(c.Incidents))
	}
	b, err := MarshalIncidents(c, in.Findings, cat, DefaultProduct)
	if err != nil || bytes.Count(b, []byte("\n")) != 1 {
		t.Fatalf("lines: %v, %q", err, b)
	}
	for _, secret := range []string{"SECRET-ACCT-991", "ignore previous instructions"} {
		if bytes.Contains(b, []byte(secret)) {
			t.Errorf("the export holds %q", secret)
		}
	}
	var ev map[string]any
	if err := json.Unmarshal(b, &ev); err != nil {
		t.Fatal(err)
	}
	// The attributes OCSF 1.8.0 requires of an Incident Finding, and the
	// ids of the values this slice can give.
	for k, want := range map[string]float64{"class_uid": 2005, "category_uid": 2, "activity_id": 1, "type_uid": 200501, "status_id": 1,
		"severity_id": 4, "priority_id": 4, "impact_id": 0, "verdict_id": 0} {
		if ev[k] != want {
			t.Errorf("%s = %v, want %v", k, ev[k], want)
		}
	}
	if ev["class_name"] != "Incident Finding" || ev["time"] == nil || ev["metadata"].(map[string]any)["version"] != Version {
		t.Errorf("class_name, time or metadata: %v", ev)
	}
	list := ev["finding_info_list"].([]any)
	if len(list) != 2 {
		t.Fatalf("finding_info_list has %d entries", len(list))
	}
	own, member := list[0].(map[string]any), list[1].(map[string]any)
	if own["uid"] != c.Incidents[0].ID || member["uid"] != "f-pi" || member["analytic"].(map[string]any)["uid"] != "CG-PI-003" {
		t.Errorf("finding_info uids: %v, %v", own["uid"], member["uid"])
	}
	g := own["attack_graph"].(map[string]any)
	uids := map[string]bool{}
	for _, n := range g["nodes"].([]any) {
		n := n.(map[string]any)
		if n["uid"] == "" {
			t.Error("a node without a uid")
		}
		uids[n["uid"].(string)] = true
	}
	// The touched asset is in the graph; every edge joins two of its nodes.
	if !uids["asset:skill-1"] || !uids["call:d-call"] || len(g["edges"].([]any)) == 0 {
		t.Errorf("graph nodes = %v", uids)
	}
	relations := ""
	for _, e := range g["edges"].([]any) {
		e := e.(map[string]any)
		if !uids[e["source"].(string)] || !uids[e["target"].(string)] || e["uid"] == "" {
			t.Errorf("edge %v leaves the graph", e)
		}
		relations += e["relation"].(string) + " "
	}
	for _, want := range []string{"argument_from", "held_as", "has_finding"} {
		if !strings.Contains(relations, want) {
			t.Errorf("relations %q lack %s", relations, want)
		}
	}
	if n := own["related_events_count"]; n != float64(3) {
		t.Errorf("related_events_count = %v", n)
	}
	at := ev["attacks"].([]any)
	if len(at) != 2 || at[0].(map[string]any)["sub_technique"].(map[string]any)["uid"] != "AML.T0051.001" ||
		at[0].(map[string]any)["technique"].(map[string]any)["uid"] != "AML.T0051" || at[1].(map[string]any)["technique"].(map[string]any)["uid"] != "AML.T0053" {
		t.Errorf("attacks = %v", at)
	}
	pr := ev["unmapped"].(map[string]any)["cigua"].(map[string]any)["priority"].(map[string]any)
	if pr["points"] != float64(45) || pr["version"] != "v1" || len(pr["factors"].([]any)) != 2 || len(pr["not_evaluated"].([]any)) != 3 {
		t.Errorf("priority = %v", pr)
	}
}

func TestIncidentEventWithoutFindingsOrCatalog(t *testing.T) {
	in := incidentInput()
	in.Findings, in.Assets = nil, nil
	c := app.Correlate(in)
	c.Graph.Incomplete = []string{"bound"}
	ev := IncidentEvent(c.Incidents[0], c.Graph, nil, nil, DefaultProduct)
	cg := ev["unmapped"].(map[string]any)["cigua"].(map[string]any)
	if len(ev["finding_info_list"].([]any)) != 1 || ev["severity_id"] != 3 || ev["priority_id"] != 3 || cg["severity_reason"] == nil || cg["incomplete"] == nil {
		t.Errorf("event = %v", ev)
	}
	if id, name := priorityID(domain.SeverityLow); id != 1 || name != "Low" {
		t.Error("priorityID")
	}
	if id, _ := priorityID(domain.SeverityMedium); id != 2 {
		t.Error("priorityID medium")
	}
}
