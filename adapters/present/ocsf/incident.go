package ocsf

import (
	"encoding/json"
	"strings"

	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
)

// ClassIncidentFinding is OCSF's Incident Finding.
const ClassIncidentFinding = 2005

func init() { classNames[ClassIncidentFinding] = "Incident Finding" }

// priorityID maps a priority band to OCSF priority_id (1 Low to 4 Critical).
func priorityID(band domain.Severity) (int, string) {
	switch band {
	case domain.SeverityCritical:
		return 4, "Critical"
	case domain.SeverityHigh:
		return 3, "High"
	case domain.SeverityMedium:
		return 2, "Medium"
	}
	return 1, "Low"
}

// attacks renders the ATLAS techniques of detection ids as OCSF attack
// objects, each id once, in the order given.
func attacks(cat *domain.Catalog, ids []domain.DetectionID) []any {
	out := []any{}
	seen := map[string]bool{}
	for _, id := range ids {
		e, ok := cat.Lookup(id)
		if !ok {
			continue
		}
		for _, t := range e.ATLAS {
			if seen[t] {
				continue
			}
			seen[t] = true
			a := map[string]any{"version": "ATLAS " + e.ATLASVersion}
			// AML.T0051.001 is a sub-technique of AML.T0051.
			if strings.Count(t, ".") >= 2 {
				a["sub_technique"] = map[string]any{"uid": t}
				a["technique"] = map[string]any{"uid": t[:strings.LastIndex(t, ".")]}
			} else {
				a["technique"] = map[string]any{"uid": t}
			}
			out = append(out, a)
		}
	}
	return out
}

// IncidentEvent renders an incident as an OCSF Incident Finding (class
// 2005, ADR-0081 §2.5). The first finding_info is the incident itself, with
// its attack_graph and the decisions and approvals it groups as
// related_events; one finding_info per member finding follows. The explained
// priority and Cigua's own keys are under unmapped.cigua. It holds ids,
// names and counts, never content: findings is read for titles only.
//
// Status is always New: nothing sets a status or a verdict yet, and tickets
// and src_url are not emitted.
func IncidentEvent(inc domain.Incident, g *app.Graph, findings map[string]domain.Finding, cat *domain.Catalog, p Product) map[string]any {
	sev := SeverityID(inc.Severity)
	pid, pname := priorityID(inc.Priority.Band)
	product := map[string]any{"name": p.Name, "vendor_name": p.Vendor, "version": p.Version}

	in := map[domain.EntityID]bool{}
	nodes, related := []any{}, []any{}
	node := func(id domain.EntityID, desc string) {
		if in[id] {
			return
		}
		in[id] = true
		n, _ := g.Node(id)
		nodes = append(nodes, map[string]any{"uid": id.String(), "name": n.Label, "type": string(id.Kind), "desc": desc})
	}
	own := map[string]any{
		"uid": inc.ID, "title": inc.Title,
		"desc":            "Grouped by rule " + inc.Rule + ".",
		"analytic":        map[string]any{"uid": inc.Rule, "name": inc.Rule, "type_id": 1, "type": "Rule"},
		"product":         product,
		"first_seen_time": inc.First.UnixMilli(), "last_seen_time": inc.Last.UnixMilli(),
	}
	list := []any{own}
	for _, m := range inc.Members {
		node(m.Entity, m.Role)
		if m.Entity.Kind != domain.EntityFinding {
			sid := SeverityID(m.Severity)
			related = append(related, map[string]any{"uid": m.Entity.String(), "type": string(m.Entity.Kind), "title": m.Role,
				"severity_id": sid, "severity": severityCaption[sid], "first_seen_time": m.Time.UnixMilli()})
			continue
		}
		f := findings[m.Entity.Value]
		list = append(list, map[string]any{
			"uid": m.Entity.Value, "title": f.Title,
			"analytic":        map[string]any{"uid": string(m.Detection), "name": f.Title, "type_id": 1, "type": "Rule"},
			"attacks":         attacks(cat, []domain.DetectionID{m.Detection}),
			"first_seen_time": m.Time.UnixMilli(), "last_seen_time": m.Time.UnixMilli(),
		})
	}
	assets := []any{}
	for _, a := range inc.Assets {
		if a.Touched {
			node(a.Asset, "Asset the incident touches")
		}
		assets = append(assets, map[string]any{"uid": a.Asset.Value, "name": a.Name, "touched": a.Touched})
	}
	edges := []any{}
	seen := map[string]bool{}
	for id := range in {
		for _, e := range g.Edges(id) {
			uid := string(e.Kind) + " " + e.From.String() + " " + e.To.String()
			if e.Strength != domain.KeyStrong || !in[e.From] || !in[e.To] || seen[uid] {
				continue
			}
			seen[uid] = true
			edges = append(edges, map[string]any{"uid": uid, "source": e.From.String(), "target": e.To.String(), "relation": string(e.Kind),
				"name": string(e.Kind), "is_directed": true, "data": map[string]any{"joined_on": e.Evidence[0].Key}})
		}
	}
	sortByUID(edges)
	own["attack_graph"] = map[string]any{"uid": inc.ID, "name": inc.Title, "is_directed": true, "nodes": nodes, "edges": edges}
	own["related_events"] = related
	own["related_events_count"] = len(related)

	factors := func(fs []domain.PriorityFactor) []any {
		out := []any{}
		for _, f := range fs {
			out = append(out, map[string]any{"name": f.Name, "points": f.Points, "reason": f.Reason, "record": f.Record})
		}
		return out
	}
	rel := []string{}
	for _, m := range inc.Related {
		rel = append(rel, m.Entity.String())
	}
	cigua := map[string]any{
		"rule": inc.Rule, "agent": inc.Agent, "session": inc.Session, "session_verified": inc.SessionVerified,
		"pending": inc.Pending, "members_omitted": inc.MembersOmitted, "related": rel, "assets": assets,
		"priority": map[string]any{"version": inc.Priority.Version, "points": inc.Priority.Points,
			"factors": factors(inc.Priority.Factors), "not_evaluated": factors(inc.Priority.NotEvaluated)},
	}
	if inc.SeverityReason != "" {
		cigua["severity_reason"] = inc.SeverityReason
	}
	if len(g.Incomplete) > 0 {
		cigua["incomplete"] = g.Incomplete
	}
	return map[string]any{
		"class_uid": ClassIncidentFinding, "class_name": classNames[ClassIncidentFinding],
		"category_uid": 2, "category_name": "Findings",
		"activity_id": 1, "activity_name": "Create", "type_uid": ClassIncidentFinding*100 + 1,
		"severity_id": sev, "severity": severityCaption[sev],
		"status_id": 1, "status": "New",
		"priority_id": pid, "priority": pname,
		"impact_id": 0, "impact": "Unknown",
		"verdict_id": 0, "verdict": "Unknown",
		"time": inc.Last.UnixMilli(), "start_time": inc.First.UnixMilli(), "end_time": inc.Last.UnixMilli(),
		"message": inc.Title, "desc": inc.Title,
		"metadata":          map[string]any{"version": Version, "uid": inc.ID, "product": product},
		"finding_info_list": list,
		"attacks":           attacks(cat, inc.Detections),
		"unmapped":          map[string]any{"cigua": cigua},
	}
}

func sortByUID(xs []any) {
	for i := 1; i < len(xs); i++ {
		for j := i; j > 0 && xs[j].(map[string]any)["uid"].(string) < xs[j-1].(map[string]any)["uid"].(string); j-- {
			xs[j], xs[j-1] = xs[j-1], xs[j]
		}
	}
}

// MarshalIncidents renders the incidents of a correlation as OCSF JSON
// lines, one Incident Finding per line.
func MarshalIncidents(c app.Correlation, findings []domain.Finding, cat *domain.Catalog, p Product) ([]byte, error) {
	by := make(map[string]domain.Finding, len(findings))
	for _, f := range findings {
		by[f.ID] = f
	}
	var out []byte
	for _, inc := range c.Incidents {
		b, err := json.Marshal(IncidentEvent(inc, c.Graph, by, cat, p))
		if err != nil {
			return nil, err
		}
		out = append(append(out, b...), '\n')
	}
	return out, nil
}
