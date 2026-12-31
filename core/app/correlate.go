package app

import (
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strings"
	"time"

	"github.com/ayege/cigua/core/domain"
)

// RuleUntrustedThenHeld is the one built-in incident rule (ADR-0081,
// amendment 1): in one agent's session, untrusted content was read and flow
// control then held or blocked a tool call.
const RuleUntrustedThenHeld = "untrusted-read-then-held-call"

// Bounds of incidents (ADR-0081 §3.4).
const (
	MaxIncidentMembers = 500
	MaxIncidents       = 1000
)

// Correlation is the result of one evaluation: the graph with its incidents
// added as nodes, and the incidents by priority.
type Correlation struct {
	Graph     *Graph
	Incidents []domain.Incident
}

// Incident returns the incident with the given id.
func (c Correlation) Incident(id string) (domain.Incident, bool) {
	for _, i := range c.Incidents {
		if i.ID == id {
			return i, true
		}
	}
	return domain.Incident{}, false
}

// Correlate builds the entity graph and groups its records into incidents.
//
// A session whose id the agent could not choose groups every decision that
// did not pass, every finding and every approval of the session. A session
// the client named groups only what recorded evidence reaches from the held
// or blocked call: its approval, the content its arguments matched and the
// findings of those requests. Other records of such a session are listed as
// related and count for nothing.
//
// It never lowers a severity: an incident's severity is the highest of its
// members, and its priority band is never below that.
func Correlate(in GraphInput) Correlation {
	g := BuildGraph(in)
	c := correlator{in: in, g: g, findings: map[string]domain.Finding{}, decisions: map[string]domain.DecisionEvent{}, approvals: map[string]domain.Approval{}}
	type sessionKey struct{ agent, session string }
	groups := map[sessionKey][]domain.DecisionEvent{}
	var keys []sessionKey
	for _, e := range in.Decisions {
		c.decisions[e.ID] = e
		if e.Agent == "" || e.Session == "" {
			continue
		}
		k := sessionKey{e.Agent, e.Session}
		if _, ok := groups[k]; !ok {
			keys = append(keys, k)
		}
		groups[k] = append(groups[k], e)
	}
	for _, f := range in.Findings {
		c.findings[f.ID] = f
	}
	for _, a := range in.Approvals {
		c.approvals[a.ID] = a
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].agent != keys[j].agent {
			return keys[i].agent < keys[j].agent
		}
		return keys[i].session < keys[j].session
	})
	var out []domain.Incident
	for _, k := range keys {
		out = append(out, c.session(k.agent, k.session, groups[k])...)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Priority.Points != out[j].Priority.Points {
			return out[i].Priority.Points > out[j].Priority.Points
		}
		if !out[i].Last.Equal(out[j].Last) {
			return out[i].Last.After(out[j].Last)
		}
		return out[i].ID < out[j].ID
	})
	if len(out) > MaxIncidents {
		g.limited("more incidents exist than the bound of 1,000; those with the highest priority are kept")
		out = out[:MaxIncidents]
	}
	for _, inc := range out {
		g.addIncident(inc)
	}
	return Correlation{Graph: g, Incidents: out}
}

type correlator struct {
	in        GraphInput
	g         *Graph
	findings  map[string]domain.Finding
	decisions map[string]domain.DecisionEvent
	approvals map[string]domain.Approval
}

// anchor reports a tool call that flow control held or blocked after the
// session read untrusted content.
func anchor(e domain.DecisionEvent) bool {
	return e.Kind == domain.KindToolCall && e.Control == domain.ControlFlow && e.Untrusted &&
		(e.Action == domain.ActionRequireApproval || e.Action == domain.ActionBlock)
}

// members is an incident's members while it is built, by entity.
type members struct {
	by    map[domain.EntityID]domain.IncidentMember
	order []domain.EntityID
}

func (m *members) add(mem domain.IncidentMember) bool {
	if _, ok := m.by[mem.Entity]; ok {
		return false
	}
	if m.by == nil {
		m.by = map[domain.EntityID]domain.IncidentMember{}
	}
	m.by[mem.Entity] = mem
	m.order = append(m.order, mem.Entity)
	return true
}

func (c *correlator) member(id domain.EntityID, role string) (domain.IncidentMember, bool) {
	n, ok := c.g.Node(id)
	if !ok {
		return domain.IncidentMember{}, false
	}
	m := domain.IncidentMember{Entity: id, Role: role, Severity: n.Severity, Time: n.Time}
	switch id.Kind {
	case domain.EntityFinding:
		m.Detection = c.findings[id.Value].DetectionID
	case domain.EntityCall, domain.EntityInspection:
		if ds := c.decisions[id.Value].Detections; len(ds) > 0 {
			m.Detection = ds[0]
		}
	}
	return m, true
}

// chain adds what recorded evidence reaches from one anchor: the call, its
// approval, the content its arguments matched, and the findings of the
// requests of any of them.
func (c *correlator) chain(m *members, e domain.DecisionEvent) {
	role := "Held by flow control after untrusted content"
	if e.Action == domain.ActionBlock {
		role = "Blocked by flow control after untrusted content"
	}
	id := decisionEntity(e)
	if mem, ok := c.member(id, role); ok {
		m.add(mem)
	}
	queue := []domain.EntityID{id}
	for len(queue) > 0 {
		at := queue[0]
		queue = queue[1:]
		for _, edge := range c.g.Edges(at) {
			if edge.From != at || edge.Strength != domain.KeyStrong {
				continue
			}
			var r string
			switch edge.Kind {
			case domain.EdgeHeldAs:
				r = "The approval of the held call"
			case domain.EdgeArgumentFrom:
				r = "Content a held argument matched"
				if edge.To.Kind == domain.EntityFinding {
					r = "Finding on content a held argument matched"
				}
			case domain.EdgeMarkedBy:
				r = "Finding that marked the session"
			case domain.EdgeSameRequest:
				r = "Finding of the same request"
			default:
				continue
			}
			if mem, ok := c.member(edge.To, r); ok && m.add(mem) {
				queue = append(queue, edge.To)
			}
		}
	}
}

func (c *correlator) session(agent, session string, ds []domain.DecisionEvent) []domain.Incident {
	sort.SliceStable(ds, func(i, j int) bool { return ds[i].Time.Before(ds[j].Time) })
	var anchors []domain.DecisionEvent
	for _, e := range ds {
		if anchor(e) {
			anchors = append(anchors, e)
		}
	}
	if len(anchors) == 0 {
		return nil
	}
	if c.g.SessionVerified(agent, session) {
		var m members
		for _, a := range anchors {
			c.chain(&m, a)
		}
		c.wholeSession(agent, session, ds, func(mem domain.IncidentMember) { m.add(mem) })
		return []domain.Incident{c.incident(agent, session, true, anchors, m, nil)}
	}
	// The client named the session: each chain of evidence is its own
	// incident, and chains that share a record are one.
	var chains []members
	var chainAnchors [][]domain.DecisionEvent
	for _, a := range anchors {
		var m members
		c.chain(&m, a)
		merged := false
		for i := range chains {
			if shares(chains[i], m) {
				for _, id := range m.order {
					chains[i].add(m.by[id])
				}
				chainAnchors[i] = append(chainAnchors[i], a)
				merged = true
				break
			}
		}
		if !merged {
			chains = append(chains, m)
			chainAnchors = append(chainAnchors, []domain.DecisionEvent{a})
		}
	}
	var out []domain.Incident
	for i, m := range chains {
		var related []domain.IncidentMember
		c.wholeSession(agent, session, ds, func(mem domain.IncidentMember) {
			if _, in := m.by[mem.Entity]; !in {
				mem.Role = "Same session id, which the client chose"
				related = append(related, mem)
			}
		})
		out = append(out, c.incident(agent, session, false, chainAnchors[i], m, related))
	}
	return out
}

func shares(a, b members) bool {
	for id := range b.by {
		if _, ok := a.by[id]; ok {
			return true
		}
	}
	return false
}

// wholeSession hands add every record of the session that is a node of the
// graph and did not simply pass: decisions, findings and approvals.
func (c *correlator) wholeSession(agent, session string, ds []domain.DecisionEvent, add func(domain.IncidentMember)) {
	for _, e := range ds {
		if _, ok := decisionNode(e); !ok {
			continue
		}
		role := ""
		switch {
		case e.Kind == domain.KindInspection && e.Provenance == string(domain.ProvUntrusted) && e.Action.Passes() && len(e.Detections) == 0:
			role = "Untrusted content read in the session"
		case e.Kind == domain.KindInspection:
			role = "Content inspected in the session: " + e.Action.String()
		case !e.Action.Passes():
			role = "Tool call in the session: " + e.Action.String()
		case riskyAllowed(e):
			role = "Tool call allowed after untrusted content"
		default:
			continue
		}
		if mem, ok := c.member(decisionEntity(e), role); ok {
			add(mem)
		}
		if e.ApprovalID != "" {
			if mem, ok := c.member(domain.EntityID{Kind: domain.EntityApproval, Value: e.ApprovalID}, "Approval in the session"); ok {
				add(mem)
			}
		}
	}
	for _, f := range c.in.Findings {
		if f.ID == "" || f.Attributes[AttrAgent] != agent || f.Attributes[AttrSession] != session {
			continue
		}
		if mem, ok := c.member(domain.EntityID{Kind: domain.EntityFinding, Value: f.ID}, "Finding in the session"); ok {
			add(mem)
		}
	}
}

// riskyAllowed reports a privileged or egress tool call that went through
// after the session read untrusted content. A tool no class names counts:
// the guard treats it as privileged.
func riskyAllowed(e domain.DecisionEvent) bool {
	return e.Kind == domain.KindToolCall && e.Action.Passes() && e.Untrusted && riskyClass(e.ToolClass)
}

func riskyClass(c domain.ToolClassName) bool {
	return c == domain.ClassPrivileged || c == domain.ClassEgress || c == ""
}

func (c *correlator) incident(agent, session string, verified bool, anchors []domain.DecisionEvent, m members, related []domain.IncidentMember) domain.Incident {
	inc := domain.Incident{Rule: RuleUntrustedThenHeld, Agent: agent, Session: session, SessionVerified: verified, Related: related}
	for _, id := range m.order {
		inc.Members = append(inc.Members, m.by[id])
	}
	// Past the bound the most severe members stay, and the rest are counted.
	if len(inc.Members) > MaxIncidentMembers {
		sort.SliceStable(inc.Members, func(i, j int) bool { return inc.Members[i].Severity > inc.Members[j].Severity })
		inc.MembersOmitted = len(inc.Members) - MaxIncidentMembers
		inc.Members = inc.Members[:MaxIncidentMembers]
	}
	sort.SliceStable(inc.Members, func(i, j int) bool { return inc.Members[i].Time.Before(inc.Members[j].Time) })
	if len(inc.Related) > MaxIncidentMembers {
		inc.Related = inc.Related[:MaxIncidentMembers]
	}
	seen := map[domain.DetectionID]bool{}
	for _, mem := range inc.Members {
		if inc.First.IsZero() || mem.Time.Before(inc.First) {
			inc.First = mem.Time
		}
		if mem.Time.After(inc.Last) {
			inc.Last = mem.Time
		}
		ids := []domain.DetectionID{mem.Detection}
		if mem.Entity.Kind != domain.EntityFinding {
			ids = c.decisions[mem.Entity.Value].Detections
		}
		for _, d := range ids {
			if d != "" && !seen[d] {
				seen[d] = true
				inc.Detections = append(inc.Detections, d)
			}
		}
	}
	inc.Severity = inc.WorstMember()
	if inc.Severity == domain.SeverityUnknown {
		inc.Severity = domain.SeverityMedium
		inc.SeverityReason = "No member carries a severity. A call held or blocked after untrusted content is rated medium."
	}
	first := anchors[0]
	verb := "held"
	if first.Action == domain.ActionBlock {
		verb = "blocked"
	}
	inc.Title = "Untrusted content, then a " + verb + " call to " + GraphName(first.Tool)
	seed := []string{"cigua-incident-v1", inc.Rule, agent, session, inc.First.UTC().Truncate(time.Hour).Format(time.RFC3339)}
	if !verified {
		seed = append(seed, first.ID)
	}
	sum := sha256.Sum256([]byte(strings.Join(seed, "\x00")))
	inc.ID = hex.EncodeToString(sum[:8])

	facts := IncidentFacts{}
	for _, mem := range inc.Members {
		switch mem.Entity.Kind {
		case domain.EntityFinding:
			facts.Findings = append(facts.Findings, c.findings[mem.Entity.Value])
		case domain.EntityCall:
			facts.Calls = append(facts.Calls, c.decisions[mem.Entity.Value])
		case domain.EntityApproval:
			a := c.approvals[mem.Entity.Value]
			facts.Approvals = append(facts.Approvals, a)
			if a.Status == domain.ApprovalPending && (c.in.Now.IsZero() || a.ExpiresAt.IsZero() || a.ExpiresAt.After(c.in.Now)) {
				inc.Pending = true
			}
		}
	}
	for _, a := range facts.Approvals {
		for _, call := range c.g.callsOf[a.ID] {
			facts.ApprovedClass = append(facts.ApprovedClass, ApprovedCall{Approval: a, Class: c.decisions[call.Value].ToolClass})
			break
		}
	}
	inc.Assets = c.assets(inc)
	inc.Priority = ScoreIncident(inc, facts)
	return inc
}

// assets lists the assets an incident reaches. Only an asset that a member
// finding names by a strong key is touched; one reached by the agent's
// derived identity, a server's name or a location is possibly related.
func (c *correlator) assets(inc domain.Incident) []domain.IncidentAsset {
	by := map[domain.EntityID]*domain.IncidentAsset{}
	var order []domain.EntityID
	reach := func(at domain.EntityID) {
		for _, e := range c.g.Edges(at) {
			if e.To != at || e.From.Kind != domain.EntityAsset {
				continue
			}
			a := by[e.From]
			if a == nil {
				n, _ := c.g.Node(e.From)
				a = &domain.IncidentAsset{Asset: e.From, Name: n.Label}
				by[e.From] = a
				order = append(order, e.From)
			}
			if e.Kind == domain.EdgeHasFinding && e.Strength == domain.KeyStrong {
				a.Touched = true
			}
			if len(a.Evidence) < MaxEdgeEvidence {
				a.Evidence = append(a.Evidence, e.Evidence[0])
			}
		}
	}
	reach(domain.EntityID{Kind: domain.EntityAgent, Value: inc.Agent})
	for _, m := range inc.Members {
		reach(m.Entity)
	}
	out := make([]domain.IncidentAsset, 0, len(order))
	for _, id := range order {
		out = append(out, *by[id])
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Touched && !out[j].Touched })
	return out
}

func (g *Graph) addIncident(inc domain.Incident) {
	id := inc.Entity()
	if !g.addNode(domain.Node{ID: id, Label: inc.Title, Severity: inc.Severity, Status: "priority " + inc.Priority.Band.String(), Time: inc.Last}) {
		return
	}
	for _, m := range inc.Members {
		g.addEdge(domain.EdgeGroups, id, m.Entity, domain.KeyStrong, domain.EdgeEvidence{Key: "rule", Value: inc.Rule, Record: m.Entity.Value, Time: m.Time, Note: m.Role + "."})
	}
	for _, m := range inc.Related {
		g.addEdge(domain.EdgeGroups, id, m.Entity, domain.KeyWeak, domain.EdgeEvidence{Key: "session", Value: GraphName(inc.Session), Record: m.Entity.Value, Time: m.Time, Note: m.Role + "."})
	}
	for _, a := range inc.Assets {
		s := domain.KeyWeak
		if a.Touched {
			s = domain.KeyStrong
		}
		ev := domain.EdgeEvidence{Key: "incident", Value: inc.ID}
		if len(a.Evidence) > 0 {
			ev = a.Evidence[0]
		}
		g.addEdge(domain.EdgeTouches, id, a.Asset, s, ev)
	}
}
