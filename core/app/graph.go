package app

import (
	"sort"
	"strings"
	"time"

	"github.com/ayege/cigua/core/domain"
)

// Bounds of the entity graph (ADR-0081 §3.4). A graph that reaches one says
// so in Incomplete and never drops data silently.
const (
	MaxGraphNodes    = 50_000
	MaxGraphEdges    = 200_000
	MaxEdgeEvidence  = 8
	MaxGraphNameSize = 80
)

// GraphInput is what the entity graph is built from: the records Cigua
// already stores. Approvals are read for their ids, status, times and hold
// detail; their arguments are never read.
type GraphInput struct {
	Assets    []domain.Asset
	Findings  []domain.Finding
	Decisions []domain.DecisionEvent
	Approvals []domain.Approval
	// Catalog rates a decision by the detections it fired. Nil: decisions
	// carry no severity.
	Catalog *domain.Catalog
	// Now decides whether a pending approval still waits. Zero: it does.
	Now time.Time
}

// Graph is the entity graph of one evaluation: nodes by canonical id and
// edges that carry their evidence. It is built once and then only read.
type Graph struct {
	nodes map[domain.EntityID]*domain.Node
	edges []domain.Edge
	adj   map[domain.EntityID][]int
	seen  map[edgeKey]int
	// Incomplete names each bound the graph reached and what was left out.
	Incomplete []string

	maxNodes, maxEdges int
	verified           map[domain.EntityID]bool // session -> every decision named a verified origin
	byRequest          map[requestKey][]domain.EntityID
	callsOf            map[string][]domain.EntityID // approval id -> calls
}

type edgeKey struct {
	kind     domain.EdgeKind
	from, to domain.EntityID
}

type requestKey struct{ agent, request string }

func newGraph(maxNodes, maxEdges int) *Graph {
	return &Graph{nodes: map[domain.EntityID]*domain.Node{}, adj: map[domain.EntityID][]int{}, seen: map[edgeKey]int{},
		maxNodes: maxNodes, maxEdges: maxEdges, verified: map[domain.EntityID]bool{},
		byRequest: map[requestKey][]domain.EntityID{}, callsOf: map[string][]domain.EntityID{}}
}

// GraphName makes a name from the traffic safe to show: control characters
// become spaces and it is cut at MaxGraphNameSize.
func GraphName(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r >= 0x80 && r < 0xa0 || r == 0x2028 || r == 0x2029 || r >= 0x202a && r <= 0x202e || r >= 0x2066 && r <= 0x2069 {
			return ' '
		}
		return r
	}, s)
	if r := []rune(s); len(r) > MaxGraphNameSize {
		s = string(r[:MaxGraphNameSize-1]) + "…"
	}
	return strings.TrimSpace(s)
}

func (g *Graph) limited(what string) {
	for _, s := range g.Incomplete {
		if s == what {
			return
		}
	}
	g.Incomplete = append(g.Incomplete, what)
}

// addNode adds n unless its id is known, and reports whether the id is in
// the graph afterwards.
func (g *Graph) addNode(n domain.Node) bool {
	if n.ID.Value == "" {
		return false
	}
	if _, ok := g.nodes[n.ID]; ok {
		return true
	}
	if len(g.nodes) >= g.maxNodes {
		g.limited("the graph holds its bound of nodes; more records exist than are shown")
		return false
	}
	g.nodes[n.ID] = &n
	return true
}

func (g *Graph) note(id domain.EntityID, s string) {
	if n := g.nodes[id]; n != nil && len(n.Notes) < MaxEdgeEvidence {
		n.Notes = append(n.Notes, s)
	}
}

// addEdge joins two known nodes. A second edge of the same kind between
// them adds its evidence to the first; a strong key wins over a weak one.
func (g *Graph) addEdge(kind domain.EdgeKind, from, to domain.EntityID, strength domain.KeyStrength, ev domain.EdgeEvidence) {
	if g.nodes[from] == nil || g.nodes[to] == nil || from == to {
		return
	}
	k := edgeKey{kind, from, to}
	if i, ok := g.seen[k]; ok {
		e := &g.edges[i]
		if strength == domain.KeyStrong {
			e.Strength = domain.KeyStrong
		}
		if len(e.Evidence) < MaxEdgeEvidence {
			e.Evidence = append(e.Evidence, ev)
		}
		return
	}
	if len(g.edges) >= g.maxEdges {
		g.limited("the graph holds its bound of edges; more relations exist than are shown")
		return
	}
	g.seen[k] = len(g.edges)
	g.adj[from] = append(g.adj[from], len(g.edges))
	g.adj[to] = append(g.adj[to], len(g.edges))
	g.edges = append(g.edges, domain.Edge{Kind: kind, From: from, To: to, Strength: strength, Evidence: []domain.EdgeEvidence{ev}})
}

// Node returns the node of an id.
func (g *Graph) Node(id domain.EntityID) (domain.Node, bool) {
	n := g.nodes[id]
	if n == nil {
		return domain.Node{}, false
	}
	return *n, true
}

// Size is the number of nodes and edges.
func (g *Graph) Size() (nodes, edges int) { return len(g.nodes), len(g.edges) }

// Edges returns the edges that touch id, in the order they were built.
func (g *Graph) Edges(id domain.EntityID) []domain.Edge {
	out := make([]domain.Edge, 0, len(g.adj[id]))
	for _, i := range g.adj[id] {
		out = append(out, g.edges[i])
	}
	return out
}

// Nodes returns the nodes of one kind ("" for all), most severe first, then
// newest, then by id.
func (g *Graph) Nodes(kind domain.EntityKind) []domain.Node {
	var out []domain.Node
	for _, n := range g.nodes {
		if kind == "" || n.ID.Kind == kind {
			out = append(out, *n)
		}
	}
	sortNodes(out)
	return out
}

func sortNodes(ns []domain.Node) {
	sort.Slice(ns, func(i, j int) bool {
		a, b := ns[i], ns[j]
		if a.Severity != b.Severity {
			return a.Severity > b.Severity
		}
		if !a.Time.Equal(b.Time) {
			return a.Time.After(b.Time)
		}
		return a.ID.String() < b.ID.String()
	})
}

// GraphView is the part of the graph around one entity.
type GraphView struct {
	Center domain.Node
	// Nodes holds the centre first, then the entities reached, nearest
	// first and within one distance the most severe first.
	Nodes []domain.Node
	Edges []domain.Edge
	// Omitted counts entities within the depth that the limit left out.
	Omitted int
}

// Around returns the entities within depth edges of id, at most limit of
// them. Edges count in both directions. It is a breadth-first search with a
// visited set, so its cost is bounded by the nodes and edges it reads.
func (g *Graph) Around(id domain.EntityID, depth, limit int) (GraphView, bool) {
	c, ok := g.Node(id)
	if !ok {
		return GraphView{}, false
	}
	v := GraphView{Center: c, Nodes: []domain.Node{c}}
	in := map[domain.EntityID]bool{id: true}
	visited := map[domain.EntityID]bool{id: true}
	frontier := []domain.EntityID{id}
	for d := 0; d < depth && len(frontier) > 0; d++ {
		var next []domain.Node
		for _, at := range frontier {
			for _, i := range g.adj[at] {
				e := g.edges[i]
				other := e.From
				if other == at {
					other = e.To
				}
				if visited[other] {
					continue
				}
				visited[other] = true
				next = append(next, *g.nodes[other])
			}
		}
		sortNodes(next)
		frontier = frontier[:0]
		for _, n := range next {
			if len(v.Nodes) >= limit {
				v.Omitted++
				continue
			}
			v.Nodes = append(v.Nodes, n)
			in[n.ID] = true
			frontier = append(frontier, n.ID)
		}
	}
	seen := map[int]bool{}
	for _, n := range v.Nodes {
		for _, i := range g.adj[n.ID] {
			if e := g.edges[i]; !seen[i] && in[e.From] && in[e.To] {
				seen[i] = true
				v.Edges = append(v.Edges, e)
			}
		}
	}
	return v, true
}

// BuildGraph builds the entity graph over stored records (ADR-0081,
// amendment 1). Strong keys join; weak keys make edges marked weak, which
// only suggest. Within each kind of record the most severe are added first,
// so a bound leaves out the least severe.
func BuildGraph(in GraphInput) *Graph {
	return buildGraph(in, MaxGraphNodes, MaxGraphEdges)
}

func buildGraph(in GraphInput, maxNodes, maxEdges int) *Graph {
	g := newGraph(maxNodes, maxEdges)
	ax := g.addAssets(in.Assets)
	g.addDecisions(in, ax)
	fx := g.addFindings(in.Findings, ax)
	g.addApprovals(in.Approvals, fx)
	return g
}

type assetIndex struct {
	byID, byDigest, byLocation, bySpiffe, mcpByName map[string][]domain.EntityID
}

func assetEntity(a domain.Asset) domain.EntityID {
	id := a.ID
	if id == "" {
		id = AssetID(a.Kind, a.Location)
	}
	return domain.EntityID{Kind: domain.EntityAsset, Value: id}
}

func (g *Graph) addAssets(assets []domain.Asset) assetIndex {
	ax := assetIndex{byID: map[string][]domain.EntityID{}, byDigest: map[string][]domain.EntityID{}, byLocation: map[string][]domain.EntityID{},
		bySpiffe: map[string][]domain.EntityID{}, mcpByName: map[string][]domain.EntityID{}}
	for _, a := range assets {
		id := assetEntity(a)
		if _, dup := g.nodes[id]; dup || !g.addNode(domain.Node{ID: id, Label: GraphName(a.Name), Status: string(a.Kind), Time: a.Discovered}) {
			continue
		}
		ax.byID[id.Value] = append(ax.byID[id.Value], id)
		if a.Digest != "" {
			ax.byDigest[a.Digest] = append(ax.byDigest[a.Digest], id)
		}
		if a.Location != "" {
			ax.byLocation[a.Location] = append(ax.byLocation[a.Location], id)
		}
		if s := a.Properties["spiffe_id"]; s != "" {
			ax.bySpiffe[s] = append(ax.bySpiffe[s], id)
		}
		if a.Kind == domain.AssetMCPServer && a.Name != "" {
			ax.mcpByName[a.Name] = append(ax.mcpByName[a.Name], id)
		}
	}
	return ax
}

// agentNode adds the agent and, when it is named, the session, and returns
// the entity a record of that agent and session hangs from.
func (g *Graph) agentNode(agent, session string, ax assetIndex) (domain.EntityID, bool) {
	if agent == "" {
		return domain.EntityID{}, false
	}
	a := domain.EntityID{Kind: domain.EntityAgent, Value: agent}
	if _, known := g.nodes[a]; !known {
		if !g.addNode(domain.Node{ID: a, Label: GraphName(agent)}) {
			return domain.EntityID{}, false
		}
		for _, asset := range ax.bySpiffe[agent] {
			g.addEdge(domain.EdgeRunsAs, asset, a, domain.KeyWeak, domain.EdgeEvidence{Key: "spiffe_id", Value: GraphName(agent), Record: asset.Value,
				Note: "The inventory derives this identity from the workload's namespace and service account; SPIRE did not confirm it."})
		}
	}
	if session == "" {
		return a, true
	}
	s := domain.SessionEntity(agent, session)
	if _, known := g.nodes[s]; !known {
		if !g.addNode(domain.Node{ID: s, Label: GraphName(session)}) {
			return a, true
		}
		g.addEdge(domain.EdgeActedIn, a, s, domain.KeyStrong, domain.EdgeEvidence{Key: "agent and session", Value: GraphName(session)})
	}
	return s, true
}

// SessionVerified reports whether every decision of the session named an
// origin the agent could not choose (ADR-0044).
func (g *Graph) SessionVerified(agent, session string) bool {
	return g.verified[domain.SessionEntity(agent, session)]
}

func (g *Graph) parentStrength(parent domain.EntityID) domain.KeyStrength {
	if parent.Kind == domain.EntitySession && !g.verified[parent] {
		return domain.KeyWeak
	}
	return domain.KeyStrong
}

// decisionNode reports whether a decision is an entity of the graph and of
// which kind: every tool call, and every inspection that did not simply
// pass trusted content.
func decisionNode(e domain.DecisionEvent) (domain.EntityKind, bool) {
	switch e.Kind {
	case domain.KindToolCall:
		return domain.EntityCall, true
	case domain.KindInspection:
		if !e.Action.Passes() || len(e.Detections) > 0 || e.Provenance == string(domain.ProvUntrusted) {
			return domain.EntityInspection, true
		}
	}
	return "", false
}

func decisionEntity(e domain.DecisionEvent) domain.EntityID {
	k, _ := decisionNode(e)
	return domain.EntityID{Kind: k, Value: e.ID}
}

func decisionSeverity(cat *domain.Catalog, e domain.DecisionEvent) domain.Severity {
	worst := domain.SeverityUnknown
	if cat == nil {
		return worst
	}
	for _, d := range e.Detections {
		if _, ok := cat.Lookup(d); ok && cat.Severity(d) > worst {
			worst = cat.Severity(d)
		}
	}
	return worst
}

func decisionLabel(e domain.DecisionEvent) string {
	if e.Kind == domain.KindToolCall {
		if e.Server == "" {
			return GraphName(e.Tool)
		}
		return GraphName(e.Tool) + " on " + GraphName(e.Server)
	}
	l := strings.ReplaceAll(strings.ToLower(string(e.Direction)), "_", " ")
	if e.Provenance != "" {
		l += " (" + e.Provenance + ")"
	}
	return strings.TrimSpace(l)
}

func (g *Graph) addDecisions(in GraphInput, ax assetIndex) {
	ds := make([]domain.DecisionEvent, 0, len(in.Decisions))
	unverified := map[domain.EntityID]bool{}
	for _, e := range in.Decisions {
		if _, ok := decisionNode(e); !ok || e.ID == "" {
			continue
		}
		ds = append(ds, e)
		if e.Agent != "" && e.Session != "" {
			s := domain.SessionEntity(e.Agent, e.Session)
			if e.SessionSource.Verified() {
				g.verified[s] = true
			} else {
				unverified[s] = true
			}
		}
	}
	for s := range unverified {
		delete(g.verified, s)
	}
	sort.SliceStable(ds, func(i, j int) bool {
		if a, b := ds[i].Action.Passes(), ds[j].Action.Passes(); a != b {
			return !a
		}
		if !ds[i].Time.Equal(ds[j].Time) {
			return ds[i].Time.Before(ds[j].Time)
		}
		return ds[i].ID < ds[j].ID
	})
	for _, e := range ds {
		id := decisionEntity(e)
		if !g.addNode(domain.Node{ID: id, Label: decisionLabel(e), Status: e.Action.String(), Severity: decisionSeverity(in.Catalog, e), Time: e.Time}) {
			continue
		}
		if parent, ok := g.agentNode(e.Agent, e.Session, ax); ok {
			kind := domain.EdgeMade
			if id.Kind == domain.EntityInspection {
				kind = domain.EdgeRead
			}
			g.addEdge(kind, parent, id, g.parentStrength(parent), domain.EdgeEvidence{Key: "session source", Value: string(e.SessionSource), Record: e.ID, Time: e.Time})
		}
		if e.Agent != "" && e.RequestID != "" {
			k := requestKey{e.Agent, e.RequestID}
			g.byRequest[k] = append(g.byRequest[k], id)
		}
		if id.Kind != domain.EntityCall {
			continue
		}
		if e.ApprovalID != "" {
			g.callsOf[e.ApprovalID] = append(g.callsOf[e.ApprovalID], id)
		}
		for _, asset := range ax.mcpByName[e.Server] {
			g.addEdge(domain.EdgeServes, asset, id, domain.KeyWeak, domain.EdgeEvidence{Key: "server name", Value: GraphName(e.Server), Record: e.ID, Time: e.Time,
				Note: "The call and the inventoried MCP server share a name; no identity ties them."})
		}
	}
}

type findingIndex struct {
	byRequest map[requestKey][]domain.Finding
}

func (g *Graph) addFindings(findings []domain.Finding, ax assetIndex) findingIndex {
	fx := findingIndex{byRequest: map[requestKey][]domain.Finding{}}
	fs := make([]domain.Finding, len(findings))
	copy(fs, findings)
	sort.SliceStable(fs, func(i, j int) bool {
		if fs[i].Severity != fs[j].Severity {
			return fs[i].Severity > fs[j].Severity
		}
		return fs[i].Time.After(fs[j].Time)
	})
	noID := 0
	for _, f := range fs {
		if f.ID == "" {
			noID++
			continue
		}
		id := domain.EntityID{Kind: domain.EntityFinding, Value: f.ID}
		label := f.Title
		if label == "" {
			label = string(f.DetectionID)
		}
		if _, dup := g.nodes[id]; dup || !g.addNode(domain.Node{ID: id, Label: GraphName(label), Status: string(f.DetectionID), Severity: f.Severity, Time: f.Time}) {
			continue
		}
		g.findingAssets(f, id, ax)
		agent, request := f.Attributes[AttrAgent], f.Attributes["request_id"]
		if agent == "" {
			continue
		}
		joined := false
		if request != "" {
			k := requestKey{agent, request}
			fx.byRequest[k] = append(fx.byRequest[k], f)
			for _, d := range g.byRequest[k] {
				joined = true
				g.addEdge(domain.EdgeSameRequest, d, id, domain.KeyStrong, domain.EdgeEvidence{Key: "request id and agent", Value: GraphName(request), Record: f.ID, Time: f.Time})
			}
		}
		if parent, ok := g.agentNode(agent, f.Attributes[AttrSession], ax); ok && !joined {
			g.addEdge(domain.EdgeReportedIn, parent, id, g.parentStrength(parent), domain.EdgeEvidence{Key: "agent and session", Value: GraphName(f.Attributes[AttrSession]), Record: f.ID, Time: f.Time})
		}
	}
	if noID > 0 {
		g.limited("findings without an id are not in the graph")
	}
	return fx
}

// findingAssets joins a finding to the assets it is about: by the asset id
// a posture or imported finding names, by equal digests, or, as a
// suggestion only, by equal locations.
func (g *Graph) findingAssets(f domain.Finding, id domain.EntityID, ax assetIndex) {
	strong := false
	if v := f.Attributes[AttrAssetID]; v != "" {
		for _, a := range ax.byID[v] {
			strong = true
			g.addEdge(domain.EdgeHasFinding, a, id, domain.KeyStrong, domain.EdgeEvidence{Key: "asset_id", Value: v, Record: f.ID, Time: f.Time})
		}
	}
	if d := f.Resource.Digest; d != "" {
		for _, a := range ax.byDigest[d] {
			strong = true
			g.addEdge(domain.EdgeHasFinding, a, id, domain.KeyStrong, domain.EdgeEvidence{Key: "digest", Value: d, Record: f.ID, Time: f.Time})
		}
	}
	if loc := f.Resource.Location; !strong && loc != "" && f.Resource.Kind != "content" {
		for _, a := range ax.byLocation[loc] {
			g.addEdge(domain.EdgeHasFinding, a, id, domain.KeyWeak, domain.EdgeEvidence{Key: "resource location", Value: GraphName(loc), Record: f.ID, Time: f.Time,
				Note: "The finding and the asset name the same location; the author of the file or workload chose it."})
		}
	}
}

var sourceWords = map[string]string{
	domain.SourceToolResult:     "a tool result",
	domain.SourceFile:           "a file or media part",
	domain.SourceAgentMessage:   "another agent's message",
	domain.SourceToolDefinition: "a tool definition",
	domain.SourceContent:        "untrusted content",
	domain.SourceWritten:        "a location an earlier call was to write",
}

// SourceNote says in words which content a source is. It names ids only.
func SourceNote(s domain.ContentSource) string {
	w := sourceWords[s.Kind]
	if w == "" {
		w = "content"
	}
	if s.Tool != "" {
		w += " of tool " + GraphName(s.Tool)
	}
	if s.Server != "" {
		w += " on " + GraphName(s.Server)
	}
	if s.CallID != "" {
		w += ", call id " + GraphName(s.CallID)
	}
	if s.RequestID != "" {
		w += ", request " + GraphName(s.RequestID)
	}
	return w
}

// flatSources lists a hold's sources with those a written location took its
// values from, one step deep as they are stored.
func flatSources(ss []domain.ContentSource) []domain.ContentSource {
	var out []domain.ContentSource
	for _, s := range ss {
		out = append(out, s)
		out = append(out, s.From...)
	}
	return out
}

func (g *Graph) addApprovals(approvals []domain.Approval, fx findingIndex) {
	as := make([]domain.Approval, len(approvals))
	copy(as, approvals)
	sort.SliceStable(as, func(i, j int) bool { return as[i].Created.Before(as[j].Created) })
	for _, a := range as {
		if a.ID == "" {
			continue
		}
		id := domain.EntityID{Kind: domain.EntityApproval, Value: a.ID}
		label := GraphName(a.Tool)
		if a.Server != "" {
			label += " on " + GraphName(a.Server)
		}
		n := domain.Node{ID: id, Label: label, Status: string(a.Status), Time: a.Created}
		if who := a.DecidedBy; who != "" || a.Approver != "" {
			if who == "" {
				who = a.Approver
			}
			n.Notes = append(n.Notes, "Decided by "+GraphName(who)+".")
		}
		if _, dup := g.nodes[id]; dup || !g.addNode(n) {
			continue
		}
		origin := id
		calls := g.callsOf[a.ID]
		for _, c := range calls {
			g.addEdge(domain.EdgeHeldAs, c, id, domain.KeyStrong, domain.EdgeEvidence{Key: "approval id", Value: a.ID, Record: c.Value, Time: a.Created})
		}
		if len(calls) > 0 {
			origin = calls[0]
			for _, c := range calls {
				if g.nodes[c].Time.Before(g.nodes[origin].Time) {
					origin = c
				}
			}
		} else {
			session := a.Session
			if session == "" && a.Held != nil {
				session = a.Held.Event.Session
			}
			if parent, ok := g.agentNode(a.Agent, session, assetIndex{}); ok {
				g.addEdge(domain.EdgeHeldAs, parent, id, g.parentStrength(parent), domain.EdgeEvidence{Key: "agent and session", Value: GraphName(session), Record: a.ID, Time: a.Created,
					Note: "The decision that held this call is not among the records read."})
			}
		}
		if a.Held == nil {
			g.note(id, "No detail of the hold was recorded.")
			continue
		}
		g.holdSources(a, origin, fx)
	}
}

// holdSources draws where a held call's arguments came from: an edge to
// the inspection and the findings of each source's request, joined on the
// request id together with the agent.
func (g *Graph) holdSources(a domain.Approval, origin domain.EntityID, fx findingIndex) {
	link := func(kind domain.EdgeKind, what string, s domain.ContentSource) {
		note := what + " matched a value first seen in " + SourceNote(s) + "."
		if kind == domain.EdgeMarkedBy {
			note = "The session was marked by " + SourceNote(s) + "."
		}
		ev := domain.EdgeEvidence{Key: "argument", Value: strings.TrimPrefix(what, "Argument "), Record: a.ID, Time: s.Time, Note: note}
		if kind == domain.EdgeMarkedBy {
			ev.Key, ev.Value = "detection id", string(s.Finding)
		}
		k := requestKey{a.Agent, s.RequestID}
		found := false
		if s.RequestID != "" {
			for _, d := range g.byRequest[k] {
				if d.Kind == domain.EntityInspection {
					found = true
					g.addEdge(kind, origin, d, domain.KeyStrong, ev)
				}
			}
			for _, f := range fx.byRequest[k] {
				if kind == domain.EdgeMarkedBy && s.Finding != "" && f.DetectionID != s.Finding {
					continue
				}
				found = true
				g.addEdge(kind, origin, domain.EntityID{Kind: domain.EntityFinding, Value: f.ID}, domain.KeyStrong, ev)
			}
		}
		if !found {
			g.note(origin, note+" That request is not among the records read.")
		}
	}
	for _, arg := range a.Held.Arguments {
		name := "Argument " + GraphName(arg.Name)
		if len(arg.Sources) == 0 {
			g.note(origin, name+": no source was recorded for it.")
			continue
		}
		for _, s := range flatSources(arg.Sources) {
			link(domain.EdgeArgumentFrom, name, s)
		}
	}
	for _, s := range flatSources(a.Held.ToolName) {
		link(domain.EdgeArgumentFrom, "The tool's name", s)
	}
	for _, s := range flatSources(a.Held.Flagged) {
		link(domain.EdgeMarkedBy, "", s)
	}
	if a.Held.Cut {
		g.note(origin, "More was affected than is listed: a list reached its bound.")
	}
}
