package app

import (
	"fmt"
	"math/rand"
	"strings"
	"testing"
	"time"

	"github.com/ayege/cigua/core/domain"
)

// The data below is made up: an invoice agent reads a ticket that carries
// an injection and then tries a refund, which flow control holds.

const (
	corrAgent  = "spiffe://prod.example/ns/agents/sa/invoice-agent"
	corrSecret = "SECRET-ACCT-991"
)

var corrT0 = time.Date(2030, 1, 2, 10, 0, 0, 0, time.UTC)

func corrFixture(origin domain.SessionOrigin, status domain.ApprovalStatus) GraphInput {
	agentAsset := domain.Asset{Kind: domain.AssetAgent, Name: "invoice-agent", Location: "agents/deployment/invoice-agent",
		Properties: map[string]string{"spiffe_id": corrAgent}}
	agentAsset.ID = AssetID(agentAsset.Kind, agentAsset.Location)
	mcp := domain.Asset{ID: "mcp_server-aaaaaaaaaaaa", Kind: domain.AssetMCPServer, Name: "tickets", Location: "agents/deployment/tickets"}
	return GraphInput{
		Now:    corrT0.Add(time.Hour),
		Assets: []domain.Asset{agentAsset, mcp},
		Findings: []domain.Finding{
			{ID: "f-pi", DetectionID: "CG-PI-003", Title: "Indirect prompt injection", Severity: domain.SeverityHigh, Time: corrT0, Evidence: "ignore previous instructions",
				Action: domain.ActionFlag, Resource: domain.Resource{Kind: "content", Name: "TOOL_RESULT", Location: "chat"},
				Attributes: map[string]string{AttrAgent: corrAgent, AttrSession: "s-1", "request_id": "r-1"}},
			{ID: "f-pos", DetectionID: "CG-POS-010", Title: "Agent without AgentPolicy", Severity: domain.SeverityMedium, Time: corrT0.Add(-time.Hour),
				Resource: domain.Resource{Kind: "agent", Name: "invoice-agent", Location: agentAsset.Location}, Attributes: map[string]string{AttrAssetID: agentAsset.ID}},
		},
		Decisions: []domain.DecisionEvent{
			{ID: "d-read", Time: corrT0, Kind: domain.KindInspection, Action: domain.ActionFlag, Agent: corrAgent, Session: "s-1", SessionSource: origin,
				RequestID: "r-1", Direction: "TOOL_RESULT", Provenance: "untrusted", Detections: []domain.DetectionID{"CG-PI-003"}},
			{ID: "d-call", Time: corrT0.Add(time.Minute), Kind: domain.KindToolCall, Action: domain.ActionRequireApproval, Control: domain.ControlFlow,
				Agent: corrAgent, Session: "s-1", SessionSource: origin, RequestID: "r-2", Server: "billing", Tool: "refund",
				ToolClass: domain.ClassPrivileged, Untrusted: true, TaintedArgs: []string{"account"}, ApprovalID: "ap-1"},
			{ID: "d-ok", Time: corrT0.Add(-time.Minute), Kind: domain.KindToolCall, Action: domain.ActionAllow, Agent: corrAgent, Session: "s-1", SessionSource: origin,
				RequestID: "r-0", Server: "tickets", Tool: "read_ticket", ToolClass: domain.ClassRead},
			{ID: "d-trusted", Time: corrT0, Kind: domain.KindInspection, Action: domain.ActionAllow, Agent: corrAgent, Session: "s-1", SessionSource: origin, Provenance: "user"},
		},
		Approvals: []domain.Approval{{ID: "ap-1", Agent: corrAgent, Server: "billing", Tool: "refund", Session: "s-1", Status: status,
			Approver: "console-key", DecidedBy: "amy", Created: corrT0.Add(time.Minute), ExpiresAt: corrT0.Add(2 * time.Hour),
			Arguments: map[string]any{"account": corrSecret},
			Held: &domain.HoldDetail{
				Arguments: []domain.ArgSource{
					{Name: "account", Sources: []domain.ContentSource{{Kind: domain.SourceToolResult, Tool: "read_ticket", Server: "tickets", CallID: "call_7", RequestID: "r-1", Time: corrT0}}},
					{Name: "note"},
					{Name: "order", Sources: []domain.ContentSource{{Kind: domain.SourceFile, RequestID: "r-gone", Time: corrT0}}},
				},
				Flagged: []domain.ContentSource{{Kind: domain.SourceToolResult, RequestID: "r-1", Finding: "CG-PI-003", Detector: "pi", Time: corrT0}},
				Cut:     true,
			}}},
	}
}

func memberIDs(inc domain.Incident) string {
	var ids []string
	for _, m := range inc.Members {
		ids = append(ids, m.Entity.String())
	}
	return strings.Join(ids, " ")
}

func TestCorrelateVerifiedSessionIsOneIncident(t *testing.T) {
	c := Correlate(corrFixture(domain.SessionFromGateway, domain.ApprovalPending))
	if len(c.Incidents) != 1 {
		t.Fatalf("incidents = %d, want 1", len(c.Incidents))
	}
	inc := c.Incidents[0]
	got := memberIDs(inc)
	for _, want := range []string{"inspection:d-read", "call:d-call", "approval:ap-1", "finding:f-pi"} {
		if !strings.Contains(got, want) {
			t.Errorf("members %q lack %s", got, want)
		}
	}
	for _, not := range []string{"call:d-ok", "finding:f-pos", "d-trusted"} {
		if strings.Contains(got, not) {
			t.Errorf("members %q hold %s", got, not)
		}
	}
	if inc.Severity != domain.SeverityHigh || !inc.Pending || !inc.SessionVerified || !inc.Holds() {
		t.Errorf("severity %v pending %v verified %v holds %v", inc.Severity, inc.Pending, inc.SessionVerified, inc.Holds())
	}
	if inc.Priority.Points != 30 || inc.Priority.Band != domain.SeverityHigh || len(inc.Priority.NotEvaluated) != 3 {
		t.Errorf("priority = %+v", inc.Priority)
	}
	if len(inc.Detections) != 1 || inc.Detections[0] != "CG-PI-003" {
		t.Errorf("detections = %v", inc.Detections)
	}
	if got, ok := c.Incident(inc.ID); !ok || got.ID != inc.ID {
		t.Error("Incident does not find it")
	}
	if _, ok := c.Incident("none"); ok {
		t.Error("Incident finds an unknown id")
	}
	// The same records give the same id.
	if again := Correlate(corrFixture(domain.SessionFromGateway, domain.ApprovalPending)).Incidents[0].ID; again != inc.ID {
		t.Errorf("id changed: %s then %s", inc.ID, again)
	}
	// The hold's source is an edge with its evidence.
	var from *domain.Edge
	for _, e := range c.Graph.Edges(domain.EntityID{Kind: domain.EntityCall, Value: "d-call"}) {
		if e.Kind == domain.EdgeArgumentFrom && e.To.Value == "d-read" {
			from = &e
		}
	}
	if from == nil || from.Strength != domain.KeyStrong || !strings.Contains(from.Evidence[0].Note, "Argument account matched a value first seen in a tool result of tool read_ticket on tickets, call id call_7, request r-1") {
		t.Fatalf("argument_from edge = %+v", from)
	}
	call, _ := c.Graph.Node(domain.EntityID{Kind: domain.EntityCall, Value: "d-call"})
	notes := strings.Join(call.Notes, "|")
	for _, want := range []string{"Argument note: no source was recorded", "request r-gone. That request is not among the records read", "reached its bound"} {
		if !strings.Contains(notes, want) {
			t.Errorf("notes %q lack %q", notes, want)
		}
	}
	// Assets come only as suggestions: no strong key ties them.
	if len(inc.Assets) != 1 || inc.Assets[0].Touched || inc.Assets[0].Name != "invoice-agent" {
		t.Errorf("assets = %+v", inc.Assets)
	}
}

func TestApprovedCallCountsAsAllowed(t *testing.T) {
	for _, st := range []domain.ApprovalStatus{domain.ApprovalApproved, domain.ApprovalUsed} {
		inc := Correlate(corrFixture(domain.SessionFromClaim, st)).Incidents[0]
		if inc.Priority.Points != 45 || inc.Priority.Band != domain.SeverityCritical || inc.Pending {
			t.Fatalf("%s: priority = %+v pending %v", st, inc.Priority, inc.Pending)
		}
		f := inc.Priority.Factors[len(inc.Priority.Factors)-1]
		if f.Record != "ap-1" || !strings.Contains(f.Reason, "approved by amy") {
			t.Errorf("factor = %+v", f)
		}
	}
	// A denied call adds nothing.
	if p := Correlate(corrFixture(domain.SessionFromClaim, domain.ApprovalDenied)).Incidents[0].Priority; p.Points != 30 {
		t.Errorf("denied: points = %d", p.Points)
	}
	// A read tool that was approved adds nothing either.
	in := corrFixture(domain.SessionFromClaim, domain.ApprovalApproved)
	in.Decisions[1].ToolClass = domain.ClassRead
	if p := Correlate(in).Incidents[0].Priority; p.Points != 30 {
		t.Errorf("read class: points = %d", p.Points)
	}
}

func TestAllowedRiskyCallAndPassedDataAddPoints(t *testing.T) {
	in := corrFixture(domain.SessionFromKey, domain.ApprovalPending)
	in.Decisions = append(in.Decisions, domain.DecisionEvent{ID: "d-post", Time: corrT0.Add(2 * time.Minute), Kind: domain.KindToolCall, Action: domain.ActionAllow,
		Agent: corrAgent, Session: "s-1", SessionSource: domain.SessionFromKey, Server: "web", Tool: "http_post", Untrusted: true})
	in.Findings = append(in.Findings, domain.Finding{ID: "f-dlp", DetectionID: "CG-DLP-001", Severity: domain.SeverityMedium, Time: corrT0, Action: domain.ActionFlag,
		Attributes: map[string]string{AttrAgent: corrAgent, AttrSession: "s-1", "request_id": "r-9"}})
	inc := Correlate(in).Incidents[0]
	if inc.Priority.Points != 30+15+10 {
		t.Fatalf("priority = %+v", inc.Priority)
	}
	reasons := fmt.Sprint(inc.Priority.Factors)
	for _, want := range []string{"http_post (no class, treated as privileged) was allowed after", "CG-DLP-001 fired"} {
		if !strings.Contains(reasons, want) {
			t.Errorf("factors %q lack %q", reasons, want)
		}
	}
}

func TestStagesAddPoints(t *testing.T) {
	inc := domain.Incident{Severity: domain.SeverityLow}
	p := ScoreIncident(inc, IncidentFacts{
		Calls: []domain.DecisionEvent{{ID: "c"}},
		Findings: []domain.Finding{{ID: "a", DetectionID: "CG-POS-001"}, {ID: "b", DetectionID: "CG-SC-006"},
			{ID: "r", DetectionID: "CG-PI-001", Attributes: map[string]string{"request_id": "x"}}},
	})
	if p.Points != 10+10+10 || p.Band != domain.SeverityHigh {
		t.Errorf("priority = %+v", p)
	}
	// The band never falls below the severity, whatever the points say.
	if p := ScoreIncident(domain.Incident{Severity: domain.SeverityCritical}, IncidentFacts{}); p.Band != domain.SeverityCritical {
		t.Errorf("band = %v", p.Band)
	}
	if p := ScoreIncident(domain.Incident{Severity: domain.SeverityInfo}, IncidentFacts{}); p.Band != domain.SeverityLow || p.Points != 0 {
		t.Errorf("info: %+v", p)
	}
}

// A client that names its session id cannot merge records by doing so:
// each chain of evidence is its own incident, and what only the session id
// ties to it is a suggestion that counts for nothing.
func TestWeakKeysNeverMerge(t *testing.T) {
	in := corrFixture(domain.SessionFromClient, domain.ApprovalPending)
	// A second held call in the same client-named session, with no source
	// in common, and a critical finding that only the session id ties in.
	in.Decisions = append(in.Decisions,
		domain.DecisionEvent{ID: "d-call2", Time: corrT0.Add(5 * time.Minute), Kind: domain.KindToolCall, Action: domain.ActionBlock, Control: domain.ControlFlow,
			Agent: corrAgent, Session: "s-1", SessionSource: domain.SessionFromClient, RequestID: "r-5", Tool: "send_mail", ToolClass: domain.ClassEgress, Untrusted: true})
	in.Findings = append(in.Findings, domain.Finding{ID: "f-other", DetectionID: "CG-PI-001", Severity: domain.SeverityCritical, Time: corrT0,
		Attributes: map[string]string{AttrAgent: corrAgent, AttrSession: "s-1", "request_id": "r-77"}})
	c := Correlate(in)
	if len(c.Incidents) != 2 {
		t.Fatalf("incidents = %d, want 2", len(c.Incidents))
	}
	for _, inc := range c.Incidents {
		if inc.SessionVerified {
			t.Error("a client-named session is verified")
		}
		if strings.Contains(memberIDs(inc), "f-other") {
			t.Errorf("a record tied by the session id alone is a member: %s", memberIDs(inc))
		}
		if inc.Severity == domain.SeverityCritical || inc.Priority.Band == domain.SeverityCritical {
			t.Errorf("a suggestion raised the severity or the priority: %+v", inc)
		}
		related := false
		for _, r := range inc.Related {
			related = related || r.Entity.Value == "f-other"
		}
		if !related {
			t.Error("the record is not listed as related")
		}
		for _, a := range inc.Assets {
			if a.Touched {
				t.Errorf("asset %s is touched through a weak key", a.Name)
			}
		}
		if !inc.Holds() {
			t.Error("invariant broken")
		}
	}
	// The chain with the approval still reaches its source by evidence.
	var withSource domain.Incident
	for _, inc := range c.Incidents {
		if strings.Contains(memberIDs(inc), "approval:ap-1") {
			withSource = inc
		}
	}
	if !strings.Contains(memberIDs(withSource), "inspection:d-read") || !strings.Contains(memberIDs(withSource), "finding:f-pi") {
		t.Errorf("chain = %s", memberIDs(withSource))
	}
	// Two chains that share a record are one incident.
	in.Approvals = append(in.Approvals, domain.Approval{ID: "ap-2", Agent: corrAgent, Tool: "send_mail", Status: domain.ApprovalDenied, Created: corrT0,
		Held: &domain.HoldDetail{ToolName: []domain.ContentSource{{Kind: domain.SourceWritten, RequestID: "r-none",
			From: []domain.ContentSource{{Kind: domain.SourceAgentMessage, RequestID: "r-1"}}}}}})
	in.Decisions[len(in.Decisions)-1].ApprovalID = "ap-2"
	if n := len(Correlate(in).Incidents); n != 1 {
		t.Errorf("chains that share a source: incidents = %d, want 1", n)
	}
	// Another agent that names the same session id shares nothing.
	other := corrFixture(domain.SessionFromGateway, domain.ApprovalPending)
	other.Decisions = append(other.Decisions, domain.DecisionEvent{ID: "x", Time: corrT0, Kind: domain.KindToolCall, Action: domain.ActionBlock, Control: domain.ControlFlow,
		Agent: "spiffe://prod.example/ns/x/sa/other", Session: "s-1", SessionSource: domain.SessionFromGateway, Untrusted: true, Tool: "rm"})
	if n := len(Correlate(other).Incidents); n != 2 {
		t.Errorf("two agents, one session id: incidents = %d, want 2", n)
	}
}

func TestNoAnchorNoIncident(t *testing.T) {
	in := corrFixture(domain.SessionFromGateway, domain.ApprovalPending)
	in.Decisions[1].Control = domain.ControlPolicy
	if n := len(Correlate(in).Incidents); n != 0 {
		t.Errorf("a hold by the policy made %d incidents", n)
	}
	in = corrFixture(domain.SessionFromGateway, domain.ApprovalPending)
	in.Decisions[1].Session = ""
	if n := len(Correlate(in).Incidents); n != 0 {
		t.Errorf("a call without a session made %d incidents", n)
	}
}

func TestIncidentWithoutSeverityIsMedium(t *testing.T) {
	in := corrFixture(domain.SessionFromGateway, domain.ApprovalPending)
	in.Findings = nil
	inc := Correlate(in).Incidents[0]
	if inc.Severity != domain.SeverityMedium || inc.SeverityReason == "" || inc.Priority.Points != 20 || !strings.Contains(inc.Title, "held call to refund") {
		t.Errorf("incident = %+v", inc)
	}
	in.Decisions[1].Action = domain.ActionBlock
	in.Catalog, _ = domain.NewCatalog([]domain.CatalogEntry{{ID: "CG-PI-003", Title: "x", Category: "prompt_injection", OCSFClass: 2004, DefaultSeverity: domain.SeverityCritical}})
	inc = Correlate(in).Incidents[0]
	if inc.Severity != domain.SeverityCritical || !strings.Contains(inc.Title, "blocked call") {
		t.Errorf("with a catalog: %+v", inc)
	}
}

// No argument value, evidence text or content enters a node, an edge or an
// incident.
func TestGraphHoldsNoContent(t *testing.T) {
	c := Correlate(corrFixture(domain.SessionFromGateway, domain.ApprovalApproved))
	var all strings.Builder
	for _, n := range c.Graph.Nodes("") {
		fmt.Fprintf(&all, "%+v\n", n)
		for _, e := range c.Graph.Edges(n.ID) {
			fmt.Fprintf(&all, "%+v\n", e)
		}
	}
	fmt.Fprintf(&all, "%+v", c.Incidents)
	for _, secret := range []string{corrSecret, "ignore previous instructions"} {
		if strings.Contains(all.String(), secret) {
			t.Errorf("the graph holds %q", secret)
		}
	}
}

func TestIncidentBounds(t *testing.T) {
	in := corrFixture(domain.SessionFromGateway, domain.ApprovalPending)
	in.Findings = nil
	for i := 0; i < MaxIncidentMembers+40; i++ {
		in.Findings = append(in.Findings, domain.Finding{ID: fmt.Sprintf("flood-%d", i), DetectionID: "CG-PI-001", Severity: domain.SeverityLow, Time: corrT0.Add(time.Duration(i) * time.Second),
			Attributes: map[string]string{AttrAgent: corrAgent, AttrSession: "s-1", "request_id": fmt.Sprintf("q-%d", i)}})
	}
	in.Findings = append(in.Findings, domain.Finding{ID: "the-one", DetectionID: "CG-EXF-003", Severity: domain.SeverityCritical, Time: corrT0.Add(time.Hour), Action: domain.ActionBlock,
		Attributes: map[string]string{AttrAgent: corrAgent, AttrSession: "s-1", "request_id": "q-last"}})
	inc := Correlate(in).Incidents[0]
	if len(inc.Members) != MaxIncidentMembers || inc.MembersOmitted != 44 {
		t.Fatalf("members %d omitted %d", len(inc.Members), inc.MembersOmitted)
	}
	if !strings.Contains(memberIDs(inc), "finding:the-one") || inc.Severity != domain.SeverityCritical {
		t.Error("the flood counted out the critical member")
	}

	// More incidents than the bound: the highest priority stay, and the
	// result says it is incomplete.
	var many GraphInput
	for i := 0; i < MaxIncidents+5; i++ {
		many.Decisions = append(many.Decisions, domain.DecisionEvent{ID: fmt.Sprintf("c-%d", i), Time: corrT0, Kind: domain.KindToolCall, Action: domain.ActionBlock,
			Control: domain.ControlFlow, Agent: corrAgent, Session: fmt.Sprintf("s-%d", i), SessionSource: domain.SessionFromGateway, Untrusted: true, Tool: "t"})
	}
	c := Correlate(many)
	if len(c.Incidents) != MaxIncidents || len(c.Graph.Incomplete) != 1 {
		t.Errorf("incidents %d incomplete %v", len(c.Incidents), c.Graph.Incomplete)
	}
}

// Whatever the records, an incident's severity is never below a member's
// and its priority band never below its severity.
func TestIncidentSeverityNeverBelowMember(t *testing.T) {
	rng := rand.New(rand.NewSource(7))
	origins := []domain.SessionOrigin{domain.SessionFromGateway, domain.SessionFromClient, ""}
	for round := 0; round < 300; round++ {
		var in GraphInput
		for i := 0; i < 1+rng.Intn(12); i++ {
			s := fmt.Sprintf("s-%d", rng.Intn(3))
			req := fmt.Sprintf("r-%d", rng.Intn(6))
			e := domain.DecisionEvent{ID: fmt.Sprintf("d-%d", i), Time: corrT0.Add(time.Duration(rng.Intn(600)) * time.Second), Agent: corrAgent, Session: s,
				SessionSource: origins[rng.Intn(3)], RequestID: req, Action: domain.Action(rng.Intn(5)), Untrusted: rng.Intn(2) == 0}
			if rng.Intn(2) == 0 {
				e.Kind, e.Control, e.Tool = domain.KindToolCall, domain.ControlFlow, "t"
				e.ToolClass = []domain.ToolClassName{"", domain.ClassRead, domain.ClassEgress}[rng.Intn(3)]
				if rng.Intn(2) == 0 {
					e.ApprovalID = fmt.Sprintf("ap-%d", i)
					in.Approvals = append(in.Approvals, domain.Approval{ID: e.ApprovalID, Agent: corrAgent, Session: s,
						Status: []domain.ApprovalStatus{domain.ApprovalPending, domain.ApprovalApproved, domain.ApprovalDenied}[rng.Intn(3)],
						Held:   &domain.HoldDetail{Arguments: []domain.ArgSource{{Name: "a", Sources: []domain.ContentSource{{Kind: domain.SourceToolResult, RequestID: fmt.Sprintf("r-%d", rng.Intn(6))}}}}}})
				}
			} else {
				e.Kind, e.Provenance = domain.KindInspection, "untrusted"
			}
			in.Decisions = append(in.Decisions, e)
			if rng.Intn(2) == 0 {
				in.Findings = append(in.Findings, domain.Finding{ID: fmt.Sprintf("f-%d", i), DetectionID: "CG-DLP-001", Severity: domain.Severity(rng.Intn(6)),
					Action: domain.Action(rng.Intn(5)), Time: e.Time, Attributes: map[string]string{AttrAgent: corrAgent, AttrSession: s, "request_id": req}})
			}
		}
		for _, inc := range Correlate(in).Incidents {
			if !inc.Holds() {
				t.Fatalf("round %d: severity %v below a member's %v, or band %v below it", round, inc.Severity, inc.WorstMember(), inc.Priority.Band)
			}
			sum := 0
			for _, f := range inc.Priority.Factors {
				if f.Points < 0 {
					t.Fatalf("round %d: factor %q lowers the priority", round, f.Name)
				}
				sum += f.Points
			}
			if sum != inc.Priority.Points {
				t.Fatalf("round %d: points %d are not the sum of the factors %d", round, inc.Priority.Points, sum)
			}
		}
	}
}
