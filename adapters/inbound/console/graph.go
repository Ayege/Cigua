package console

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ayege/cigua/adapters/present/incident"
	"github.com/ayege/cigua/adapters/present/ocsf"
	"github.com/ayege/cigua/api/v1alpha1"
	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
)

// The finding graph (ADR-0081, amendment 1): incidents, and the entities
// around one of them. Everything is drawn on the server; the drawing is
// links in reading order and the same data follows as tables.

const (
	pageIncidents = "incidents"
	pageIncident  = "incident"
	pageGraph     = "graph"

	// graphNodes bounds the entities of one view; the most severe are kept
	// and the rest are counted.
	graphNodes = 200
	graphDepth = 2
)

// Records are the stored records the graph is built from. Approvals are
// read for their ids, status and hold detail; no page of the graph shows an
// argument.
type Records struct {
	Findings  []domain.Finding
	Decisions []domain.DecisionEvent
	Approvals []domain.Approval
	// Warnings name a source that could not be read; the graph is then
	// built from the rest and says so.
	Warnings []string
}

// graphRanges are the time ranges of the graph pages; the first is the default.
var graphRanges = []string{"24h", "1h", "7d"}

func graphSince(q url.Values) string {
	for _, r := range graphRanges {
		if q.Get("since") == r {
			return r
		}
	}
	return graphRanges[0]
}

// assetOf is an AIAsset as the core knows an asset. Its id is computed as
// the inventory computes it, from the kind and the location.
func assetOf(a v1alpha1.AIAsset) domain.Asset {
	kind := domain.AssetKind(a.Spec.Kind)
	return domain.Asset{ID: app.AssetID(kind, a.Spec.Location), Kind: kind, Name: a.Spec.Name, Location: a.Spec.Location,
		Digest: a.Spec.Digest, Source: a.Spec.Source, Properties: a.Spec.Properties}
}

// postureFindings are the failed posture results that name their asset's
// id, as findings the graph can join on it. A result the store already
// holds as a finding (same asset id, same detection) is left out, so one
// posture failure is one entity.
func postureFindings(rs []ReportResult, stored []domain.Finding) []domain.Finding {
	have := map[string]bool{}
	for _, f := range stored {
		if id := f.Attributes[app.AttrAssetID]; id != "" {
			have[id+"\x00"+string(f.DetectionID)] = true
		}
	}
	var out []domain.Finding
	for _, r := range rs {
		if r.AssetID == "" || r.Result != "fail" || have[r.AssetID+"\x00"+r.Policy] {
			continue
		}
		have[r.AssetID+"\x00"+r.Policy] = true
		sev, _ := domain.ParseSeverity(r.Severity)
		out = append(out, domain.Finding{ID: "posture/" + r.AssetID + "/" + r.Policy, DetectionID: domain.DetectionID(r.Policy), Title: r.Rule,
			Severity: sev, Attributes: map[string]string{app.AttrAssetID: r.AssetID}})
	}
	return out
}

// correlation is one evaluation of the graph over what the console reads.
type correlation struct {
	app.Correlation
	Findings []domain.Finding
	assets   map[string]v1alpha1.AIAsset // by asset id
	Since    string
	Warnings []string
	// NoStore: no findings store is connected, so there are no decisions
	// to group.
	NoStore bool
}

func (s *Server) correlate(ctx context.Context, snap *Snapshot, since string) correlation {
	c := correlation{Since: since, assets: map[string]v1alpha1.AIAsset{}}
	rec, err := s.Data.Records(ctx, since)
	switch {
	case errors.Is(err, ErrNotConfigured):
		c.NoStore = true
	case err != nil:
		c.Warnings = append(c.Warnings, err.Error())
	}
	c.Warnings = append(c.Warnings, rec.Warnings...)
	// The records may be shared with other requests: never append into them.
	in := app.GraphInput{Findings: append(slices.Clone(rec.Findings), postureFindings(snap.Findings, rec.Findings)...), Decisions: rec.Decisions, Approvals: rec.Approvals,
		Catalog: s.Catalog, Now: s.now()}
	for _, a := range snap.Assets {
		d := assetOf(a)
		in.Assets = append(in.Assets, d)
		if _, dup := c.assets[d.ID]; !dup {
			c.assets[d.ID] = a
		}
	}
	c.Correlation = app.Correlate(in)
	c.Findings = in.Findings
	return c
}

// recordHref is the page that shows the record behind an entity, or "".
func (c correlation) recordHref(id domain.EntityID) string {
	switch id.Kind {
	case domain.EntityFinding:
		if strings.HasPrefix(id.Value, "posture/") {
			return ""
		}
		return "/findings/" + url.PathEscape(id.Value)
	case domain.EntityCall, domain.EntityInspection:
		return "/decisions/" + url.PathEscape(id.Value)
	case domain.EntityApproval:
		return pathApprovals
	case domain.EntityIncident:
		return "/incidents/" + url.PathEscape(id.Value)
	case domain.EntityAgent:
		return "/activity?" + url.Values{"agent": {id.Value}}.Encode()
	case domain.EntityAsset:
		if a, ok := c.assets[id.Value]; ok {
			return "/inventory/asset?" + url.Values{"ns": {a.Namespace}, "name": {a.Spec.Name}}.Encode()
		}
	}
	return ""
}

func graphHref(id domain.EntityID, since string) string {
	v := url.Values{keyFrom: {id.String()}}
	if since != graphRanges[0] {
		v.Set("since", since)
	}
	return "/graph?" + v.Encode()
}

// IncidentRow is one incident of the list.
type IncidentRow struct {
	domain.Incident
	Href     string
	Severity string
	Priority string
}

// IncidentList is the Incidents page.
type IncidentList struct {
	Rows       []IncidentRow
	Since      string
	Ranges     []RangeLink
	Warnings   []string
	Incomplete []string
	NoStore    bool
	Export     string
}

// RangeLink is one time range of a graph page.
type RangeLink struct {
	Label, Href string
	Current     bool
}

func rangeLinks(path string, q url.Values, since string) []RangeLink {
	var out []RangeLink
	for _, r := range graphRanges {
		v := url.Values{}
		for _, k := range []string{keyFrom, keyView} {
			if q.Get(k) != "" {
				v.Set(k, q.Get(k))
			}
		}
		if r != graphRanges[0] {
			v.Set("since", r)
		}
		href := path
		if len(v) > 0 {
			href += "?" + v.Encode()
		}
		out = append(out, RangeLink{Label: "Last " + r, Href: href, Current: r == since})
	}
	return out
}

// Tables implements tabular: the list as a download.
func (l IncidentList) Tables() []ExportTable {
	t := ExportTable{Name: pageIncidents, Header: cols("id priority points severity title agent session session_verified members pending first_seen last_seen")}
	for _, r := range l.Rows {
		t.Rows = append(t.Rows, []string{r.ID, r.Priority, strconv.Itoa(r.Incident.Priority.Points), r.Severity, r.Title, r.Agent, r.Session,
			cellBool(r.SessionVerified), strconv.Itoa(len(r.Members) + r.MembersOmitted), cellBool(r.Pending),
			r.First.UTC().Format(time.RFC3339), r.Last.UTC().Format(time.RFC3339)})
	}
	return []ExportTable{t}
}

func (s *Server) incidentsPage(r *http.Request, snap *Snapshot, _ user) any {
	since := graphSince(r.URL.Query())
	c := s.correlate(r.Context(), snap, since)
	l := IncidentList{Since: since, Ranges: rangeLinks("/incidents", url.Values{}, since), Warnings: c.Warnings, Incomplete: c.Graph.Incomplete,
		NoStore: c.NoStore, Export: "/incidents/export?" + url.Values{"since": {since}}.Encode()}
	for _, inc := range c.Incidents {
		l.Rows = append(l.Rows, IncidentRow{Incident: inc, Href: "/incidents/" + url.PathEscape(inc.ID) + sinceQuery(since),
			Severity: inc.Severity.String(), Priority: inc.Priority.Band.String()})
	}
	return l
}

func sinceQuery(since string) string {
	if since == graphRanges[0] {
		return ""
	}
	return "?since=" + since
}

// GraphNode is one entity of a view: a row of the list and a box of the
// drawing.
type GraphNode struct {
	ID       string
	Kind     string // in words
	Label    string
	Status   string
	Severity string // "" when the entity has none
	Notes    []string
	Href     string // the graph around this entity
	Record   string // the page of the record behind it, or ""
	Center   bool
	// Drawing: the box and where its text starts.
	X, Y, TextX   int
	KindY, NameY  int
	Short, Detail string // the label cut to fit the box; its status and severity
}

// GraphEdge is one relation of a view: a row of the list and a line of the
// drawing.
type GraphEdge struct {
	From, To, Words, How, Because string
	FromHref, ToHref              string
	Weak                          bool
	Path                          string // the line, as SVG path data
}

// GraphPage is a view of the graph around one entity.
type GraphPage struct {
	Title      string
	Center     GraphNode
	Nodes      []GraphNode
	Edges      []GraphEdge
	Omitted    int
	ListOnly   bool
	ListHref   string
	DrawHref   string
	Ranges     []RangeLink
	Warnings   []string
	Incomplete []string
	Width      int
	Height     int
	Columns    []GraphColumn
}

// GraphColumn heads one column of the drawing.
type GraphColumn struct {
	X     int
	Label string
}

// Heading is the page title: the entity's kind and name.
func (g GraphPage) Heading() string { return g.Title }

// Tables implements tabular: the entities and the relations as downloads.
func (g GraphPage) Tables() []ExportTable {
	nodes := ExportTable{Name: "entities", Header: cols("id kind name status severity")}
	for _, n := range g.Nodes {
		nodes.Rows = append(nodes.Rows, []string{n.ID, n.Kind, n.Label, n.Status, n.Severity})
	}
	edges := ExportTable{Name: "relations", Header: cols("from relation to joined evidence")}
	for _, e := range g.Edges {
		edges.Rows = append(edges.Rows, []string{e.From, e.Words, e.To, e.How, e.Because})
	}
	return []ExportTable{nodes, edges}
}

// Drawing geometry, in SVG user units.
const (
	boxW, boxH = 250, 52
	// bendRoom is the space right of the last column for a relation between
	// two entities of one column, which is drawn as a curve on that side.
	bendRoom     = 80
	colGap, rowG = 130, 14
	padX, padY   = 12, 34
)

func cut(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n-1]) + "…"
	}
	return s
}

// buildGraphPage lays a view out in columns by distance from the centre:
// the entity, what it relates to, and what those relate to. Within a column
// the order is the list's, so the tab order of the drawing is the reading
// order of the list.
func (c correlation) buildGraphPage(v app.GraphView, since string, depth int) GraphPage {
	g := c.Graph
	p := GraphPage{Omitted: v.Omitted, Warnings: c.Warnings, Incomplete: g.Incomplete}
	dist := map[domain.EntityID]int{v.Center.ID: 0}
	for d := 0; d < depth; d++ {
		for _, e := range v.Edges {
			for _, pair := range [][2]domain.EntityID{{e.From, e.To}, {e.To, e.From}} {
				if at, ok := dist[pair[0]]; ok && at == d {
					if _, seen := dist[pair[1]]; !seen {
						dist[pair[1]] = d + 1
					}
				}
			}
		}
	}
	rows := make([]int, depth+1)
	at := map[domain.EntityID]GraphNode{}
	for _, n := range v.Nodes {
		col := dist[n.ID]
		name := n.Label
		if name == "" {
			name = n.ID.Value
		}
		gn := GraphNode{ID: n.ID.String(), Kind: incident.KindWord(n.ID.Kind), Label: name, Status: n.Status, Notes: n.Notes,
			Href: graphHref(n.ID, since), Record: c.recordHref(n.ID), Center: n.ID == v.Center.ID,
			X: padX + col*(boxW+colGap), Y: padY + rows[col]*(boxH+rowG), Short: cut(name, 30)}
		gn.TextX, gn.KindY, gn.NameY = gn.X+10, gn.Y+19, gn.Y+39
		gn.Detail = n.Status
		if n.Severity != domain.SeverityUnknown {
			gn.Severity = n.Severity.String()
			gn.Detail = strings.TrimPrefix(gn.Detail+" · "+gn.Severity, " · ")
		}
		gn.Detail = cut(gn.Detail, 24)
		rows[col]++
		at[n.ID] = gn
		p.Nodes = append(p.Nodes, gn)
		if gn.Center {
			p.Center = gn
		}
	}
	tallest := 1
	for col, n := range rows {
		if n > tallest {
			tallest = n
		}
		if n > 0 {
			label := []string{"This entity", "Related to it", "One step further", "Further"}[min(col, 3)]
			p.Columns = append(p.Columns, GraphColumn{X: padX + col*(boxW+colGap), Label: label})
		}
	}
	p.Width = 2*padX + len(p.Columns)*boxW + (len(p.Columns)-1)*colGap + bendRoom
	p.Height = padY + tallest*(boxH+rowG)
	for _, e := range v.Edges {
		a, b := at[e.From], at[e.To]
		ge := GraphEdge{From: a.Kind + " " + a.Label, To: b.Kind + " " + b.Label, Words: incident.EdgeWords(e), How: incident.StrengthWord(e.Strength),
			Because: incident.Because(e), FromHref: a.Href, ToHref: b.Href, Weak: e.Strength == domain.KeyWeak, Path: edgePath(a, b)}
		p.Edges = append(p.Edges, ge)
	}
	p.Title = p.Center.Kind + ": " + p.Center.Label
	return p
}

// edgePath draws an edge between two boxes: a straight line between
// columns, and a curve beside the column for two boxes in the same one.
func edgePath(a, b GraphNode) string {
	if a.X > b.X {
		a, b = b, a
	}
	ay, by := a.Y+boxH/2, b.Y+boxH/2
	n := strconv.Itoa
	if a.X == b.X {
		x := a.X + boxW
		bend := x + 30 + min(abs(by-ay)/6, 70)
		return "M" + n(x) + " " + n(ay) + " C" + n(bend) + " " + n(ay) + " " + n(bend) + " " + n(by) + " " + n(x) + " " + n(by)
	}
	return "M" + n(a.X+boxW) + " " + n(ay) + " L" + n(b.X) + " " + n(by)
}

func abs(n int) int {
	if n < 0 {
		return -n
	}
	return n
}

func (s *Server) graphPage(r *http.Request, snap *Snapshot, _ user) any {
	q := r.URL.Query()
	id, err := domain.ParseEntityID(q.Get(keyFrom))
	if err != nil {
		return notFound{"The graph opens from one entity: an asset, a finding, an agent, a session, a tool call, an approval or an incident. Start from Incidents or from an asset's page."}
	}
	since := graphSince(q)
	c := s.correlate(r.Context(), snap, since)
	v, ok := c.Graph.Around(id, graphDepth, graphNodes)
	if !ok {
		return notFound{"No record of the last " + since + " names " + app.GraphName(id.String()) + ". Try a longer time range."}
	}
	p := c.buildGraphPage(v, since, graphDepth)
	p.ListOnly = q.Get(keyView) == "list"
	p.Ranges = rangeLinks("/graph", q, since)
	base := url.Values{keyFrom: {id.String()}}
	if since != graphRanges[0] {
		base.Set("since", since)
	}
	p.DrawHref = "/graph?" + base.Encode()
	base.Set(keyView, "list")
	p.ListHref = "/graph?" + base.Encode()
	return p
}

// IncidentMemberRow is one member of an incident's page.
type IncidentMemberRow struct {
	Kind, Name, Role, Severity, Detection, Href, Record string
	Time                                                time.Time
}

// IncidentAssetRow is one asset an incident reaches.
type IncidentAssetRow struct {
	Name, Kind, Href, Graph, Why string
	Touched                      bool
}

// IncidentPage is one incident.
type IncidentPage struct {
	domain.Incident
	SeverityWord string
	PriorityWord string
	Members      []IncidentMemberRow
	Related      []IncidentMemberRow
	Assets       []IncidentAssetRow
	Graph        GraphPage
	GraphHref    string
	Export       string
	Activity     string
	Warnings     []string
}

// Tables implements tabular: the entities and relations of its graph.
func (p IncidentPage) Tables() []ExportTable { return p.Graph.Tables() }

// Heading is the incident's title.
func (p IncidentPage) Heading() string { return p.Title }

func (c correlation) memberRows(ms []domain.IncidentMember, since string) []IncidentMemberRow {
	out := make([]IncidentMemberRow, 0, len(ms))
	for _, m := range ms {
		n, _ := c.Graph.Node(m.Entity)
		row := IncidentMemberRow{Kind: incident.KindWord(m.Entity.Kind), Name: n.Label, Role: m.Role, Detection: string(m.Detection),
			Href: graphHref(m.Entity, since), Record: c.recordHref(m.Entity), Time: m.Time}
		if m.Severity != domain.SeverityUnknown {
			row.Severity = m.Severity.String()
		}
		out = append(out, row)
	}
	return out
}

func (s *Server) incidentPage(r *http.Request, snap *Snapshot, _ user) any {
	since := graphSince(r.URL.Query())
	c := s.correlate(r.Context(), snap, since)
	inc, ok := c.Incident(r.PathValue("id"))
	if !ok {
		return notFound{"No incident with this id in the last " + since + ". Incidents are computed from the stored records each time, so one whose records are older than the range is not listed."}
	}
	p := IncidentPage{Incident: inc, SeverityWord: inc.Severity.String(), PriorityWord: inc.Priority.Band.String(), Warnings: c.Warnings,
		Members: c.memberRows(inc.Members, since), Related: c.memberRows(inc.Related, since), GraphHref: graphHref(inc.Entity(), since),
		Export:   "/incidents/export?" + url.Values{"since": {since}, "id": {inc.ID}}.Encode(),
		Activity: "/activity?" + url.Values{"agent": {inc.Agent}, fieldSession: {inc.Session}}.Encode()}
	for _, a := range inc.Assets {
		row := IncidentAssetRow{Name: a.Name, Href: c.recordHref(a.Asset), Graph: graphHref(a.Asset, since), Touched: a.Touched}
		if n, ok := c.Graph.Node(a.Asset); ok {
			row.Kind = kindLabel(n.Status)
		}
		if len(a.Evidence) > 0 {
			row.Why = "Joined on " + a.Evidence[0].Key + ". " + a.Evidence[0].Note
		}
		p.Assets = append(p.Assets, row)
	}
	if v, ok := c.Graph.Around(inc.Entity(), 1, graphNodes); ok {
		p.Graph = c.buildGraphPage(v, since, 1)
	}
	return p
}

// incidentsExport downloads the incidents, or one of them, as OCSF Incident
// Findings (class 2005), one per line.
func (s *Server) incidentsExport(w http.ResponseWriter, r *http.Request, _ user) {
	q := r.URL.Query()
	snap := s.Data.Snapshot(r.Context(), NeedInventory)
	c := s.correlate(r.Context(), &snap, graphSince(q))
	if id := q.Get("id"); id != "" {
		inc, ok := c.Incident(id)
		if !ok {
			s.fail(w, http.StatusNotFound, "Not found", "No incident with this id in this time range.")
			return
		}
		c.Incidents = []domain.Incident{inc}
	}
	b, err := ocsf.MarshalIncidents(c.Correlation, c.Findings, s.Catalog, ocsf.Product{Name: "Cigua", Vendor: "Cigua", Version: s.Version})
	if err != nil {
		s.fail(w, http.StatusInternalServerError, "Export failed", "The incidents could not be rendered.")
		return
	}
	w.Header().Set("Content-Type", "application/x-ndjson")
	w.Header().Set("Content-Disposition", `attachment; filename="cigua-incidents.ocsf"`)
	_, _ = w.Write(b)
}

// AssetGraph is what the graph knows of one asset, for its page: its
// findings joined by id or digest, and the incidents that reach it.
type AssetGraph struct {
	Href      string
	Findings  []GraphNode
	Incidents []IncidentAssetLink
	NoStore   bool
}

// IncidentAssetLink is an incident on an asset's page.
type IncidentAssetLink struct {
	Title, Href, Priority string
	Touched               bool
}

func (c correlation) assetGraph(a v1alpha1.AIAsset) AssetGraph {
	id := domain.EntityID{Kind: domain.EntityAsset, Value: assetOf(a).ID}
	out := AssetGraph{Href: graphHref(id, c.Since), NoStore: c.NoStore}
	for _, e := range c.Graph.Edges(id) {
		switch {
		case e.Kind == domain.EdgeHasFinding && e.Strength == domain.KeyStrong:
			n, _ := c.Graph.Node(e.To)
			gn := GraphNode{ID: n.ID.String(), Label: n.Label, Status: n.Status, Href: graphHref(n.ID, c.Since), Record: c.recordHref(n.ID)}
			if n.Severity != domain.SeverityUnknown {
				gn.Severity = n.Severity.String()
			}
			out.Findings = append(out.Findings, gn)
		case e.Kind == domain.EdgeTouches:
			if inc, ok := c.Incident(e.From.Value); ok {
				out.Incidents = append(out.Incidents, IncidentAssetLink{Title: inc.Title, Href: "/incidents/" + url.PathEscape(inc.ID),
					Priority: inc.Priority.Band.String(), Touched: e.Strength == domain.KeyStrong})
			}
		}
	}
	return out
}
