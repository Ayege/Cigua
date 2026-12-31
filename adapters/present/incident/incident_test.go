package incident

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
)

// Made-up records: one verified session with a held refund, and one
// client-named session with a blocked mail.
func input() app.GraphInput {
	const a, b = "spiffe://example.org/ns/agents/sa/support-agent", "spiffe://example.org/ns/agents/sa/notes-agent"
	t0 := time.Date(2030, 3, 4, 9, 0, 0, 0, time.UTC)
	in := app.GraphInput{
		Assets: []domain.Asset{{ID: "agent-1", Kind: domain.AssetAgent, Name: "support-agent", Properties: map[string]string{"spiffe_id": a}},
			{ID: "skill-1", Kind: domain.AssetSkill, Name: "pdf-tools", Digest: "sha256:abc"}},
		Findings: []domain.Finding{
			{ID: "f-1", DetectionID: "CG-PI-003", Title: "Indirect prompt injection", Severity: domain.SeverityHigh, Time: t0, Resource: domain.Resource{Kind: "content", Digest: "sha256:abc"},
				Attributes: map[string]string{"spiffe_id": a, "session": "s-1", "request_id": "r-1"}},
			{ID: "f-2", DetectionID: "CG-PI-001", Severity: domain.SeverityCritical, Time: t0, Attributes: map[string]string{"spiffe_id": b, "session": "abc", "request_id": "r-9"}},
		},
		Decisions: []domain.DecisionEvent{
			{ID: "d-1", Time: t0, Kind: domain.KindInspection, Action: domain.ActionFlag, Agent: a, Session: "s-1", SessionSource: domain.SessionFromGateway, RequestID: "r-1", Provenance: "untrusted"},
			{ID: "d-2", Time: t0.Add(time.Minute), Kind: domain.KindToolCall, Action: domain.ActionRequireApproval, Control: domain.ControlFlow, Agent: a, Session: "s-1",
				SessionSource: domain.SessionFromGateway, Server: "billing", Tool: "refund", ToolClass: domain.ClassPrivileged, Untrusted: true, ApprovalID: "ap-1"},
			{ID: "d-3", Time: t0, Kind: domain.KindToolCall, Action: domain.ActionBlock, Control: domain.ControlFlow, Agent: b, Session: "abc",
				SessionSource: domain.SessionFromClient, Tool: "send_mail", ToolClass: domain.ClassEgress, Untrusted: true},
		},
		Approvals: []domain.Approval{{ID: "ap-1", Agent: a, Server: "billing", Tool: "refund", Status: domain.ApprovalPending, Created: t0.Add(time.Minute),
			Held: &domain.HoldDetail{Arguments: []domain.ArgSource{{Name: "account"}, {Name: "order", Sources: []domain.ContentSource{{Kind: domain.SourceToolResult, RequestID: "r-1"}, {Kind: domain.SourceFile, RequestID: "r-1"}}}}}}},
	}
	return in
}

func TestTableAndJSON(t *testing.T) {
	c := app.Correlate(input())
	c.Graph.Incomplete = []string{"a bound"}
	c.Incidents[0].MembersOmitted = 3
	var buf bytes.Buffer
	Table(&buf, c)
	out := buf.String()
	for _, want := range []string{"INCIDENT", "high (30)", "abc (named by the client)", "A held call waits for a decision", "+30  Worst severity", "Not evaluated",
		"Asset touched: pdf-tools (skill-1)", "Possibly related asset: support-agent (agent-1)", "and 3 less severe members not listed",
		"1 more records share the session id", "Incomplete: a bound", "approval:ap-1  The approval of the held call"} {
		if !strings.Contains(out, want) {
			t.Errorf("table lacks %q:\n%s", want, out)
		}
	}
	b, err := JSON(c)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Incidents []struct {
			ID, Priority    string
			SessionVerified bool `json:"session_verified"`
			Members         []struct{ Entity, Role, Severity string }
			Related         []struct{ Entity string }
			Assets          []struct {
				ID      string
				Touched bool
			}
			Factors []struct{ Points int } `json:"priority_factors"`
		}
		Incomplete []string
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Incidents) != 2 || !doc.Incidents[0].SessionVerified || doc.Incidents[1].SessionVerified || len(doc.Incidents[1].Related) != 1 ||
		len(doc.Incidents[0].Assets) != 2 || !doc.Incidents[0].Assets[0].Touched || doc.Incidents[0].Factors[0].Points != 30 || len(doc.Incomplete) != 1 {
		t.Errorf("json = %s", b)
	}
}

func TestGraphListAndWords(t *testing.T) {
	c := app.Correlate(input())
	v, ok := c.Graph.Around(domain.EntityID{Kind: domain.EntityAsset, Value: "agent-1"}, 3, 6)
	if !ok {
		t.Fatal("no view")
	}
	c.Graph.Incomplete = []string{"a bound"}
	var buf bytes.Buffer
	GraphList(&buf, c.Graph, v)
	out := buf.String()
	for _, want := range []string{"Asset agent-1", "asset:agent-1  support-agent  [agent]", "Relations", "Asset support-agent may run as agent spiffe://example.org/ns/agents/sa/support-agent (suggested; joined on spiffe_id",
		"more entities not shown", "Incomplete: a bound", "  high"} {
		if !strings.Contains(out, want) {
			t.Errorf("list lacks %q:\n%s", want, out)
		}
	}
	// A note of an entity is listed under it, and several pieces of
	// evidence on one edge are counted.
	v, _ = c.Graph.Around(domain.EntityID{Kind: domain.EntityCall, Value: "d-2"}, 1, 50)
	buf.Reset()
	GraphList(&buf, c.Graph, v)
	for _, want := range []string{"Argument account: no source was recorded for it.", "(and 1 more)", "took an argument that matched"} {
		if !strings.Contains(buf.String(), want) {
			t.Errorf("list lacks %q:\n%s", want, buf.String())
		}
	}
	weak := func(k domain.EdgeKind) string { return EdgeWords(domain.Edge{Kind: k, Strength: domain.KeyWeak}) }
	if weak(domain.EdgeTouches) != "may relate to" || weak(domain.EdgeHasFinding) != "may be the one that has" || weak(domain.EdgeServes) != "may serve" ||
		EdgeWords(domain.Edge{Kind: "new_kind"}) != "new_kind" || KindWord("thing") != "thing" || Because(domain.Edge{}) != "" ||
		NodeName(c.Graph, domain.EntityID{Kind: domain.EntityAsset, Value: "gone"}) != "asset gone" {
		t.Error("words")
	}
}
