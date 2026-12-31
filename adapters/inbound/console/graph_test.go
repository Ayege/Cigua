package console

import (
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/ayege/cigua/api/v1alpha1"
	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
)

// Made-up records: a support agent reads a ticket that carries an
// injection, and flow control holds the refund it then tries.
const (
	gAgent  = "spiffe://example.org/ns/agents/sa/support-agent"
	gSecret = "ACC-0042-SECRET"
)

func graphFake() *fakeData {
	f := newFake()
	now := time.Now().UTC()
	agent := v1alpha1.AIAsset{Spec: v1alpha1.AIAssetSpec{Kind: "agent", Name: "support-agent", Location: "agents/deployment/support-agent",
		Properties: map[string]string{"spiffe_id": gAgent}}}
	agent.Namespace = "agents"
	f.snap.Assets = append(f.snap.Assets, agent)
	id := app.AssetID(domain.AssetAgent, agent.Spec.Location)
	f.snap.Findings = append(f.snap.Findings,
		ReportResult{Policy: "CG-POS-010", Rule: "Agent without AgentPolicy", Result: "fail", Severity: "medium", Resource: "agent/support-agent", AssetID: id},
		ReportResult{Policy: "CG-POS-004", Rule: "Privileged workload", Result: "fail", Severity: "high", Resource: "agent/support-agent-two", AssetID: "agent-other"})
	f.records = Records{
		Findings: []domain.Finding{{ID: "f-2001", DetectionID: "CG-PI-003", Title: "Indirect prompt injection " + xss, Severity: domain.SeverityHigh, Time: now.Add(-10 * time.Minute),
			Evidence: "ignore previous instructions", Attributes: map[string]string{"spiffe_id": gAgent, "session": "s-4f2", "request_id": "r-101"}}},
		Decisions: []domain.DecisionEvent{
			{ID: "d-3001", Time: now.Add(-10 * time.Minute), Kind: domain.KindInspection, Action: domain.ActionFlag, RequestID: "r-101", Session: "s-4f2",
				SessionSource: domain.SessionFromGateway, Agent: gAgent, Direction: domain.DirectionToolResult, Provenance: "untrusted", Detections: []domain.DetectionID{"CG-PI-003"}},
			{ID: "d-3002", Time: now.Add(-9 * time.Minute), Kind: domain.KindToolCall, Action: domain.ActionRequireApproval, Control: domain.ControlFlow, RequestID: "r-102",
				Session: "s-4f2", SessionSource: domain.SessionFromGateway, Agent: gAgent, Server: "billing", Tool: "refund" + xss, ToolClass: domain.ClassPrivileged,
				Untrusted: true, ApprovalID: "ap-7c1"},
		},
		Approvals: []domain.Approval{{ID: "ap-7c1", Agent: gAgent, Server: "billing", Tool: "refund", Session: "s-4f2", Status: domain.ApprovalPending,
			Created: now.Add(-9 * time.Minute), ExpiresAt: now.Add(time.Hour), Arguments: map[string]any{"account": gSecret},
			Held: &domain.HoldDetail{Arguments: []domain.ArgSource{{Name: "account", Sources: []domain.ContentSource{
				{Kind: domain.SourceToolResult, Tool: "read_ticket" + xss, Server: "tickets", CallID: "call_18", RequestID: "r-101"}}}}}}},
	}
	return f
}

func graphGet(t *testing.T, f Data, path string) string {
	t.Helper()
	_, h := newServer(t, f, Auth{IdentityHeader: "X-User"})
	w := do(h, "GET", path, nil, alice)
	if w.Code != 200 {
		t.Fatalf("%s: %d\n%s", path, w.Code, w.Body.String())
	}
	b := w.Body.String()
	// T309 and the CSP: no argument value, no evidence text, no markup from
	// the traffic, no inline style or script.
	for _, bad := range []string{gSecret, "ignore previous instructions", xss, "style=", "<script"} {
		if strings.Contains(b, bad) {
			t.Fatalf("%s holds %q", path, bad)
		}
	}
	return b
}

var incidentLink = regexp.MustCompile(`href="(/incidents/[0-9a-f]{16})"`)

func TestIncidentsListAndPage(t *testing.T) {
	f := graphFake()
	list := graphGet(t, f, "/incidents")
	for _, want := range []string{"Untrusted content, then a held call to refund", "waits for a decision", `aria-current="page"`, "OCSF Incident Findings (class 2005)",
		`<caption class="sr">Incidents, highest priority first</caption>`, "/incidents/export?since=24h"} {
		if !strings.Contains(list, want) {
			t.Errorf("list lacks %q", want)
		}
	}
	m := incidentLink.FindStringSubmatch(list)
	if m == nil {
		t.Fatal("the list links no incident")
	}
	page := graphGet(t, f, m[1])
	for _, want := range []string{"Priority:", "Worst severity", "Not counted: A path from a public route", "possibly related", "support-agent",
		"Argument account matched a value first seen in a tool result of tool read_ticket", "The approval of the held call",
		"/inventory/asset?name=support-agent&amp;ns=agents", "Skip the drawing and go to the list", `<svg class="graph"`, "A held call waits for a decision",
		"/decisions/d-3002", "/findings/f-2001", "suggested", "recorded"} {
		if !strings.Contains(page, want) {
			t.Errorf("incident page lacks %q", want)
		}
	}
	if strings.Contains(page, `<span class="pill">touched</span>`) {
		t.Error("an asset joined by a derived identity is shown as touched")
	}
	_, h := newServer(t, f, Auth{IdentityHeader: "X-User"})
	if w := do(h, "GET", "/incidents/0000000000000000", nil, alice); w.Code != 404 {
		t.Errorf("unknown incident: %d", w.Code)
	}
	// The list and an incident's relations download as tables.
	if w := do(h, "GET", "/incidents?format=csv", nil, alice); w.Code != 200 || !strings.Contains(w.Body.String(), "session_verified") {
		t.Errorf("list csv: %d %s", w.Code, w.Body.String())
	}
	if w := do(h, "GET", m[1]+"?format=csv&table=relations", nil, alice); w.Code != 200 || !strings.Contains(w.Body.String(), "was held as") {
		t.Errorf("relations csv: %d %s", w.Code, w.Body.String())
	}
}

func TestIncidentsExportIsOCSF2005(t *testing.T) {
	f := graphFake()
	_, h := newServer(t, f, Auth{IdentityHeader: "X-User"})
	w := do(h, "GET", "/incidents/export", nil, alice)
	if w.Code != 200 || w.Header().Get("Content-Type") != "application/x-ndjson" || !strings.Contains(w.Header().Get("Content-Disposition"), "cigua-incidents.ocsf") {
		t.Fatalf("export: %d %v", w.Code, w.Header())
	}
	var ev map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &ev); err != nil || ev["class_uid"] != float64(2005) {
		t.Fatalf("not one OCSF 2005 event: %v\n%s", err, w.Body.String())
	}
	if strings.Contains(w.Body.String(), gSecret) || strings.Contains(w.Body.String(), "ignore previous instructions") {
		t.Error("the export holds content")
	}
	id := ev["metadata"].(map[string]any)["uid"].(string)
	if w := do(h, "GET", "/incidents/export?id="+id, nil, alice); w.Code != 200 || !strings.Contains(w.Body.String(), id) {
		t.Errorf("one incident: %d", w.Code)
	}
	if w := do(h, "GET", "/incidents/export?id=none", nil, alice); w.Code != 404 {
		t.Errorf("unknown id: %d", w.Code)
	}
	// An API token reads no record and no incident.
	_, th := newServer(t, f, Auth{IdentityHeader: "X-User", APITokens: []string{"0123456789abcdef0123"}})
	if w := do(th, "GET", "/incidents/export", nil, map[string]string{"Authorization": "Bearer 0123456789abcdef0123"}); w.Code == 200 {
		t.Error("an API token downloaded incidents")
	}
}

// From an asset to its findings and incidents and back, by links alone.
func TestGraphFromAssetAndBack(t *testing.T) {
	f := graphFake()
	asset := graphGet(t, f, "/inventory/asset?ns=agents&name=support-agent")
	for _, want := range []string{"Findings and incidents", "Agent without AgentPolicy", "Untrusted content, then a held call to refund", "possibly related", "What is around this asset"} {
		if !strings.Contains(asset, want) {
			t.Errorf("asset page lacks %q", want)
		}
	}
	// A posture result that names another asset's id is not this asset's,
	// though its resource name contains this asset's name.
	if strings.Contains(asset, "Privileged workload") {
		t.Error("the asset page shows another asset's posture result")
	}
	id := app.AssetID(domain.AssetAgent, "agents/deployment/support-agent")
	g := graphGet(t, f, "/graph?from=asset:"+id)
	for _, want := range []string{"Asset: support-agent", `<svg class="graph"`, `class="g-node center"`, "(this entity)", "may run as", "suggested",
		"Agent without AgentPolicy", "Untrusted content, then a held call to refund", "List only", `href="#entities"`, "The inventory derives this identity",
		`<caption class="sr">Relations between the entities, each with what it rests on</caption>`} {
		if !strings.Contains(g, want) {
			t.Errorf("graph lacks %q", want)
		}
	}
	// Every box of the drawing is a link with a name, so the keyboard
	// reaches each one; and each is a row of the list.
	boxes := strings.Count(g, `class="g-node`)
	if boxes < 5 || boxes != strings.Count(g, `aria-label="`)-strings.Count(g, `role="region" aria-label="`)-strings.Count(g, `role="group" aria-label="`)-strings.Count(g, `<nav aria-label="`)-strings.Count(g, `role="search" aria-label="`) {
		t.Errorf("%d boxes; not every one is a named link", boxes)
	}
	// The list alone has no drawing.
	list := graphGet(t, f, "/graph?view=list&from=asset:"+id)
	if strings.Contains(list, "<svg class=\"graph\"") || !strings.Contains(list, "may run as") {
		t.Error("the list view draws, or lacks the relations")
	}
	// And back: the incident's graph leads to the asset.
	m := incidentLink.FindStringSubmatch(graphGet(t, f, "/incidents"))
	back := graphGet(t, f, "/graph?from=incident:"+strings.TrimPrefix(m[1], "/incidents/"))
	if !strings.Contains(back, "from=asset%3A"+id) {
		t.Error("the incident's graph does not link back to the asset")
	}
	_, h := newServer(t, f, Auth{IdentityHeader: "X-User"})
	for _, path := range []string{"/graph", "/graph?from=thing:1", "/graph?from=asset:none"} {
		if w := do(h, "GET", path, nil, alice); w.Code != 404 {
			t.Errorf("%s: %d", path, w.Code)
		}
	}
	if w := do(h, "GET", "/graph?from=asset:"+id+"&format=json&table=relations", nil, alice); w.Code != 200 || !strings.Contains(w.Body.String(), "may run as") {
		t.Errorf("relations json: %d", w.Code)
	}
	if w := do(h, "GET", "/graph?since=7d&from=asset:"+id, nil, alice); w.Code != 200 || !strings.Contains(w.Body.String(), "since=7d") {
		t.Errorf("the time range is not kept in the links: %d", w.Code)
	}
}

func TestGraphWithoutAStoreOrWithAFailingOne(t *testing.T) {
	f := graphFake()
	f.noStore = true
	if b := graphGet(t, f, "/incidents"); !strings.Contains(b, "Connect the findings store") {
		t.Error("no setup card without a store")
	}
	if b := graphGet(t, f, "/inventory/asset?ns=agents&name=support-agent"); !strings.Contains(b, "Incidents need the findings store") || !strings.Contains(b, "Agent without AgentPolicy") {
		t.Error("the asset page without a store")
	}
	f = graphFake()
	f.recErr = errors.New("store: connection refused")
	f.records.Warnings = []string{"approvals: no approver key"}
	b := graphGet(t, f, "/incidents")
	for _, want := range []string{"Built without one source", "store: connection refused", "approvals: no approver key"} {
		if !strings.Contains(b, want) {
			t.Errorf("lacks %q", want)
		}
	}
}

func TestGraphLayoutAndBounds(t *testing.T) {
	var in app.GraphInput
	for i := 0; i < graphNodes+30; i++ {
		in.Findings = append(in.Findings, domain.Finding{ID: "f" + strings.Repeat("x", i%7) + string(rune('a'+i%26)) + string(rune('a'+i/26)), Severity: domain.SeverityLow,
			Attributes: map[string]string{"spiffe_id": gAgent}})
	}
	in.Findings = append(in.Findings, domain.Finding{ID: "the-one", Severity: domain.SeverityCritical, Attributes: map[string]string{"spiffe_id": gAgent}})
	c := correlation{Correlation: app.Correlate(in), Since: "24h"}
	v, _ := c.Graph.Around(domain.EntityID{Kind: domain.EntityAgent, Value: gAgent}, graphDepth, graphNodes)
	p := c.buildGraphPage(v, "24h", graphDepth)
	if len(p.Nodes) != graphNodes || p.Omitted != 32 || p.Nodes[1].ID != "finding:the-one" {
		t.Fatalf("%d nodes, %d omitted, first %s", len(p.Nodes), p.Omitted, p.Nodes[1].ID)
	}
	if p.Width <= 0 || p.Height < graphNodes*boxH/2 || len(p.Columns) != 2 {
		t.Errorf("drawing %dx%d, %d columns", p.Width, p.Height, len(p.Columns))
	}
	if got := edgePath(GraphNode{X: 10, Y: 0}, GraphNode{X: 10, Y: 600}); !strings.HasPrefix(got, "M260 26 C") {
		t.Errorf("same-column edge = %q", got)
	}
	if got := edgePath(GraphNode{X: 400, Y: 0}, GraphNode{X: 10, Y: 0}); got != "M260 26 L400 26" {
		t.Errorf("edge = %q", got)
	}
	if cut("abcdef", 4) != "abc…" || graphSince(map[string][]string{"since": {"99y"}}) != "24h" || sinceQuery("7d") != "?since=7d" {
		t.Error("cut, graphSince or sinceQuery")
	}
}

// A posture failure the store already holds as a finding is one entity,
// not two.
func TestPostureFindingAlreadyStoredIsOneEntity(t *testing.T) {
	rs := []ReportResult{
		{Policy: "CG-POS-010", Rule: "Agent without AgentPolicy", Result: "fail", Severity: "medium", AssetID: "agent-1"},
		{Policy: "CG-POS-010", Rule: "Agent without AgentPolicy", Result: "fail", Severity: "medium", AssetID: "agent-1"},
		{Policy: "CG-POS-004", Rule: "Privileged workload", Result: "fail", Severity: "high", AssetID: "agent-1"},
		{Policy: "CG-POS-004", Rule: "Privileged workload", Result: "pass", AssetID: "agent-2"},
		{Policy: "CG-POS-004", Rule: "Privileged workload", Result: "fail"},
	}
	stored := []domain.Finding{{ID: "f-1", DetectionID: "CG-POS-004", Attributes: map[string]string{app.AttrAssetID: "agent-1"}}}
	got := postureFindings(rs, stored)
	if len(got) != 1 || got[0].DetectionID != "CG-POS-010" || got[0].ID != "posture/agent-1/CG-POS-010" {
		t.Fatalf("posture findings = %+v, want the one the store does not hold, once", got)
	}
}

// A posture result that carries an asset id belongs to that asset, or to
// none when no asset has the id: the name never overrides it.
func TestPostureResultFollowsItsAssetID(t *testing.T) {
	assets := []v1alpha1.AIAsset{
		{Spec: v1alpha1.AIAssetSpec{Kind: "agent", Name: "bot", Location: "a/deployment/bot"}},
		{Spec: v1alpha1.AIAssetSpec{Kind: "agent", Name: "bot-two", Location: "b/deployment/bot-two"}},
	}
	by := postureByAsset(assets, []ReportResult{
		{Policy: "by-id", Resource: "agent/bot", AssetID: assetOf(assets[1]).ID},
		{Policy: "gone", Resource: "agent/bot", AssetID: "agent-gone"},
		{Policy: "by-name", Resource: "agent/bot"},
	})
	if len(by[0]) != 1 || by[0][0].Policy != "by-name" || len(by[1]) != 1 || by[1][0].Policy != "by-id" {
		t.Fatalf("results by asset = %+v", by)
	}
}
