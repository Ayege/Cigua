package app

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/ayege/cigua/core/domain"
)

func TestGraphJoinsAndStrengths(t *testing.T) {
	in := corrFixture(domain.SessionFromGateway, domain.ApprovalPending)
	in.Assets = append(in.Assets,
		domain.Asset{ID: "skill-1", Kind: domain.AssetSkill, Name: "pdf-tools", Location: "skills/pdf-tools", Digest: "sha256:abc"},
		domain.Asset{ID: "skill-1", Kind: domain.AssetSkill, Name: "duplicate"})
	in.Findings = append(in.Findings,
		domain.Finding{ID: "f-digest", DetectionID: "CG-SC-006", Severity: domain.SeverityHigh, Resource: domain.Resource{Kind: "skill", Location: "elsewhere", Digest: "sha256:abc"}},
		domain.Finding{ID: "f-loc", DetectionID: "CG-SC-006", Severity: domain.SeverityLow, Resource: domain.Resource{Kind: "file", Location: "skills/pdf-tools"}},
		domain.Finding{ID: "f-lone", Severity: domain.SeverityLow, Attributes: map[string]string{AttrAgent: corrAgent, AttrSession: "s-9"}},
		domain.Finding{DetectionID: "CG-SC-001"})
	g := BuildGraph(in)
	edge := func(kind domain.EdgeKind, from, to string) domain.Edge {
		t.Helper()
		f, err := domain.ParseEntityID(from)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range g.Edges(f) {
			if e.Kind == kind && e.From == f && e.To.String() == to {
				return e
			}
		}
		t.Fatalf("no %s edge from %s to %s", kind, from, to)
		return domain.Edge{}
	}
	agentAsset := "asset:" + AssetID(domain.AssetAgent, "agents/deployment/invoice-agent")
	for _, c := range []struct {
		kind     domain.EdgeKind
		from, to string
		want     domain.KeyStrength
	}{
		{domain.EdgeHasFinding, agentAsset, "finding:f-pos", domain.KeyStrong},
		{domain.EdgeHasFinding, "asset:skill-1", "finding:f-digest", domain.KeyStrong},
		{domain.EdgeHasFinding, "asset:skill-1", "finding:f-loc", domain.KeyWeak},
		{domain.EdgeRunsAs, agentAsset, "agent:" + corrAgent, domain.KeyWeak},
		{domain.EdgeServes, "asset:mcp_server-aaaaaaaaaaaa", "call:d-ok", domain.KeyWeak},
		{domain.EdgeActedIn, "agent:" + corrAgent, "session:" + corrAgent + "/s-1", domain.KeyStrong},
		{domain.EdgeMade, "session:" + corrAgent + "/s-1", "call:d-call", domain.KeyStrong},
		{domain.EdgeRead, "session:" + corrAgent + "/s-1", "inspection:d-read", domain.KeyStrong},
		{domain.EdgeSameRequest, "inspection:d-read", "finding:f-pi", domain.KeyStrong},
		{domain.EdgeHeldAs, "call:d-call", "approval:ap-1", domain.KeyStrong},
		{domain.EdgeMarkedBy, "call:d-call", "finding:f-pi", domain.KeyStrong},
		{domain.EdgeReportedIn, "session:" + corrAgent + "/s-9", "finding:f-lone", domain.KeyWeak},
	} {
		if e := edge(c.kind, c.from, c.to); e.Strength != c.want || len(e.Evidence) == 0 || e.Evidence[0].Key == "" {
			t.Errorf("%s %s -> %s: strength %s, evidence %+v", c.kind, c.from, c.to, e.Strength, e.Evidence)
		}
	}
	if _, ok := g.Node(domain.EntityID{Kind: domain.EntityInspection, Value: "d-trusted"}); ok {
		t.Error("an inspection that passed trusted content is a node")
	}
	if len(g.Incomplete) != 1 || !strings.Contains(g.Incomplete[0], "without an id") {
		t.Errorf("incomplete = %v", g.Incomplete)
	}
	if n, _ := g.Node(domain.EntityID{Kind: domain.EntityAsset, Value: "skill-1"}); n.Label != "pdf-tools" {
		t.Errorf("a second asset of one id replaced the first: %q", n.Label)
	}
	if ap, _ := g.Node(domain.EntityID{Kind: domain.EntityApproval, Value: "ap-1"}); !strings.Contains(strings.Join(ap.Notes, " "), "Decided by amy") {
		t.Errorf("approval notes = %v", ap.Notes)
	}
}

func TestGraphClientSessionIsWeak(t *testing.T) {
	in := corrFixture(domain.SessionFromClient, domain.ApprovalPending)
	// One verified decision does not make a client-named session verified.
	in.Decisions[0].SessionSource = domain.SessionFromGateway
	g := BuildGraph(in)
	if g.SessionVerified(corrAgent, "s-1") {
		t.Fatal("verified")
	}
	for _, e := range g.Edges(domain.SessionEntity(corrAgent, "s-1")) {
		if e.Kind == domain.EdgeMade && e.Strength != domain.KeyWeak {
			t.Errorf("edge %+v is strong", e)
		}
	}
}

func TestGraphApprovalWithoutItsDecision(t *testing.T) {
	in := GraphInput{Approvals: []domain.Approval{
		{ID: "ap-9", Agent: corrAgent, Tool: "refund", Status: domain.ApprovalExpired, Held: &domain.HoldDetail{Event: domain.DecisionEvent{Session: "s-4"}}},
		{ID: "ap-old", Agent: corrAgent, Tool: "refund", Approver: "key-1"},
		{ID: "ap-9"}, {},
	}}
	g := BuildGraph(in)
	es := g.Edges(domain.EntityID{Kind: domain.EntityApproval, Value: "ap-9"})
	if len(es) != 1 || es[0].Kind != domain.EdgeHeldAs || es[0].From != domain.SessionEntity(corrAgent, "s-4") || es[0].Strength != domain.KeyWeak {
		t.Fatalf("edges = %+v", es)
	}
	old, _ := g.Node(domain.EntityID{Kind: domain.EntityApproval, Value: "ap-old"})
	if got := strings.Join(old.Notes, " "); !strings.Contains(got, "Decided by key-1") || !strings.Contains(got, "No detail of the hold was recorded") {
		t.Errorf("notes = %q", got)
	}
	if n, _ := g.Size(); n != 4 {
		t.Errorf("nodes = %d", n)
	}
}

func TestGraphBoundsKeepTheMostSevere(t *testing.T) {
	var in GraphInput
	for i := 0; i < 30; i++ {
		in.Findings = append(in.Findings, domain.Finding{ID: fmt.Sprintf("low-%d", i), Severity: domain.SeverityLow})
	}
	in.Findings = append(in.Findings, domain.Finding{ID: "critical", Severity: domain.SeverityCritical})
	g := buildGraph(in, 10, 3)
	if n, _ := g.Size(); n != 10 {
		t.Fatalf("nodes = %d", n)
	}
	if _, ok := g.Node(domain.EntityID{Kind: domain.EntityFinding, Value: "critical"}); !ok {
		t.Error("the bound left out the critical finding")
	}
	if len(g.Incomplete) != 1 || !strings.Contains(g.Incomplete[0], "bound of nodes") {
		t.Errorf("incomplete = %v", g.Incomplete)
	}
	// Edges are bounded too, and a full graph says so once.
	in = corrFixture(domain.SessionFromGateway, domain.ApprovalPending)
	g = buildGraph(in, 100, 3)
	if _, e := g.Size(); e != 3 || len(g.Incomplete) != 1 || !strings.Contains(g.Incomplete[0], "bound of edges") {
		t.Errorf("edges %d incomplete %v", e, g.Incomplete)
	}
	// Repeated evidence on one edge is bounded.
	g = newGraph(10, 10)
	a, b := domain.EntityID{Kind: domain.EntityAgent, Value: "a"}, domain.EntityID{Kind: domain.EntitySession, Value: "a/b"}
	g.addNode(domain.Node{ID: a})
	g.addNode(domain.Node{ID: b})
	g.addNode(domain.Node{})
	for i := 0; i < 20; i++ {
		g.addEdge(domain.EdgeActedIn, a, b, domain.KeyWeak, domain.EdgeEvidence{Key: "k"})
		g.note(a, "n")
	}
	g.addEdge(domain.EdgeActedIn, a, b, domain.KeyStrong, domain.EdgeEvidence{Key: "k"})
	g.addEdge(domain.EdgeActedIn, a, a, domain.KeyStrong, domain.EdgeEvidence{})
	if es := g.Edges(a); len(es) != 1 || len(es[0].Evidence) != MaxEdgeEvidence || es[0].Strength != domain.KeyStrong {
		t.Errorf("edges = %+v", es)
	}
	if n, _ := g.Node(a); len(n.Notes) != MaxEdgeEvidence {
		t.Errorf("notes = %d", len(n.Notes))
	}
}

func TestGraphAround(t *testing.T) {
	c := Correlate(corrFixture(domain.SessionFromGateway, domain.ApprovalPending))
	asset := domain.EntityID{Kind: domain.EntityAsset, Value: AssetID(domain.AssetAgent, "agents/deployment/invoice-agent")}
	v, ok := c.Graph.Around(asset, 2, 50)
	if !ok || v.Center.ID != asset || v.Nodes[0].ID != asset {
		t.Fatalf("view = %+v", v)
	}
	got := map[string]bool{}
	for _, n := range v.Nodes {
		got[n.ID.String()] = true
	}
	// From the asset: its finding, the agent that may run as it, and the
	// incident that reaches it.
	for _, want := range []string{"finding:f-pos", "agent:" + corrAgent, "incident:" + c.Incidents[0].ID, "session:" + corrAgent + "/s-1"} {
		if !got[want] {
			t.Errorf("view lacks %s: %v", want, got)
		}
	}
	for _, e := range v.Edges {
		if !got[e.From.String()] || !got[e.To.String()] {
			t.Errorf("edge %+v leaves the view", e)
		}
	}
	// And back: from the incident to the asset.
	back, _ := c.Graph.Around(c.Incidents[0].Entity(), 1, 50)
	found := false
	for _, n := range back.Nodes {
		found = found || n.ID == asset
	}
	if !found {
		t.Error("the incident does not lead back to the asset")
	}
	small, _ := c.Graph.Around(c.Incidents[0].Entity(), 2, 3)
	if len(small.Nodes) != 3 || small.Omitted == 0 {
		t.Errorf("limit: %d nodes, %d omitted", len(small.Nodes), small.Omitted)
	}
	// The most severe neighbour is kept.
	if small.Nodes[1].Severity < small.Nodes[2].Severity {
		t.Error("neighbours are not most severe first")
	}
	if _, ok := c.Graph.Around(domain.EntityID{Kind: domain.EntityAsset, Value: "none"}, 1, 5); ok {
		t.Error("a view of an unknown entity")
	}
	if n := c.Graph.Nodes(domain.EntityIncident); len(n) != 1 {
		t.Errorf("incident nodes = %d", len(n))
	}
}

func TestGraphNameAndSourceNote(t *testing.T) {
	if got := GraphName(" a\x00b\u202ec\n"); got != "a b c" {
		t.Errorf("GraphName = %q", got)
	}
	if got := GraphName(strings.Repeat("é", 200)); len([]rune(got)) != MaxGraphNameSize || !strings.HasSuffix(got, "…") {
		t.Errorf("cut = %d runes", len([]rune(got)))
	}
	if got := SourceNote(domain.ContentSource{Kind: "new-kind"}); got != "content" {
		t.Errorf("SourceNote = %q", got)
	}
	long := SourceNote(domain.ContentSource{Kind: domain.SourceToolResult, Tool: strings.Repeat("x", 500) + "<script>"})
	if strings.Contains(long, "<script>") {
		t.Error("a long tool name is not cut")
	}
	_ = time.Time{}
}
