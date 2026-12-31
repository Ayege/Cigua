// Package incident renders incidents and the entity graph (ADR-0081) as
// words, a table and JSON. It shows ids, names and counts only: the records
// it reads hold no content.
package incident

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
)

var kindWords = map[domain.EntityKind]string{
	domain.EntityAsset: "Asset", domain.EntityFinding: "Finding", domain.EntityAgent: "Agent", domain.EntitySession: "Session",
	domain.EntityCall: "Tool call", domain.EntityInspection: "Inspected content", domain.EntityApproval: "Approval", domain.EntityIncident: "Incident",
}

// KindWord names an entity kind as a person reads it.
func KindWord(k domain.EntityKind) string {
	if w := kindWords[k]; w != "" {
		return w
	}
	return string(k)
}

var edgeWords = map[domain.EdgeKind]string{
	domain.EdgeHasFinding: "has", domain.EdgeActedIn: "acted in", domain.EdgeMade: "made", domain.EdgeRead: "read",
	domain.EdgeReportedIn: "has", domain.EdgeSameRequest: "raised", domain.EdgeHeldAs: "was held as",
	domain.EdgeArgumentFrom: "took an argument that matched", domain.EdgeMarkedBy: "was marked by",
	domain.EdgeRunsAs: "may run as", domain.EdgeServes: "may serve", domain.EdgeGroups: "groups", domain.EdgeTouches: "touches",
}

// EdgeWords is the relation of an edge as a verb between its two ends. A
// weak edge is worded as a possibility.
func EdgeWords(e domain.Edge) string {
	w := edgeWords[e.Kind]
	if w == "" {
		w = string(e.Kind)
	}
	if e.Strength == domain.KeyWeak {
		switch e.Kind {
		case domain.EdgeRunsAs, domain.EdgeServes:
		case domain.EdgeTouches, domain.EdgeGroups:
			w = "may relate to"
		default:
			w = "may be the one that " + w
		}
	}
	return w
}

// NodeName is a node as "Kind name", or its id when it has no name.
func NodeName(g *app.Graph, id domain.EntityID) string {
	n, _ := g.Node(id)
	name := n.Label
	if name == "" {
		name = id.Value
	}
	return strings.ToLower(KindWord(id.Kind)) + " " + name
}

// StrengthWord says how an edge was joined.
func StrengthWord(s domain.KeyStrength) string {
	if s == domain.KeyWeak {
		return "suggested"
	}
	return "recorded"
}

// Because says what an edge rests on: the key that joined its ends and its
// value, then what the evidence notes.
func Because(e domain.Edge) string {
	if len(e.Evidence) == 0 {
		return ""
	}
	ev := e.Evidence[0]
	s := "joined on " + ev.Key
	if ev.Value != "" {
		s += " " + ev.Value
	}
	if ev.Note != "" {
		s += ". " + ev.Note
	}
	if n := len(e.Evidence) - 1; n > 0 {
		s += fmt.Sprintf(" (and %d more)", n)
	}
	return s
}

// EdgeSentence is one edge in a sentence with its evidence.
func EdgeSentence(g *app.Graph, e domain.Edge) string {
	s := NodeName(g, e.From) + " " + EdgeWords(e) + " " + NodeName(g, e.To)
	s = strings.ToUpper(s[:1]) + s[1:]
	return s + " (" + StrengthWord(e.Strength) + "; " + Because(e) + ")"
}

// GraphList writes a view of the graph as a list: the entities, then one
// sentence per edge.
func GraphList(w io.Writer, g *app.Graph, v app.GraphView) {
	fmt.Fprintf(w, "%s %s\n", KindWord(v.Center.ID.Kind), v.Center.ID.Value)
	for _, n := range v.Nodes {
		line := "  " + n.ID.String()
		if n.Label != "" {
			line += "  " + n.Label
		}
		if n.Status != "" {
			line += "  [" + n.Status + "]"
		}
		if n.Severity != domain.SeverityUnknown {
			line += "  " + n.Severity.String()
		}
		fmt.Fprintln(w, line)
		for _, note := range n.Notes {
			fmt.Fprintln(w, "      "+note)
		}
	}
	if v.Omitted > 0 {
		fmt.Fprintf(w, "  and %d more entities not shown\n", v.Omitted)
	}
	fmt.Fprintln(w, "Relations")
	for _, e := range v.Edges {
		fmt.Fprintln(w, "  "+EdgeSentence(g, e))
	}
	for _, s := range g.Incomplete {
		fmt.Fprintln(w, "Incomplete: "+s)
	}
}

// Table writes incidents as a table, then each incident's priority reasons.
func Table(w io.Writer, c app.Correlation) {
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "INCIDENT\tPRIORITY\tSEVERITY\tMEMBERS\tAGENT\tSESSION\tTITLE")
	for _, i := range c.Incidents {
		session := i.Session
		if !i.SessionVerified {
			session += " (named by the client)"
		}
		fmt.Fprintf(tw, "%s\t%s (%d)\t%s\t%d\t%s\t%s\t%s\n", i.ID, i.Priority.Band, i.Priority.Points, i.Severity, len(i.Members)+i.MembersOmitted, i.Agent, session, i.Title)
	}
	_ = tw.Flush()
	for _, i := range c.Incidents {
		fmt.Fprintf(w, "\n%s  %s\n", i.ID, i.Title)
		if i.Pending {
			fmt.Fprintln(w, "  A held call waits for a decision.")
		}
		fmt.Fprintf(w, "  Priority %s, %d points (formula %s):\n", i.Priority.Band, i.Priority.Points, i.Priority.Version)
		for _, f := range i.Priority.Factors {
			fmt.Fprintf(w, "    +%d  %s. %s\n", f.Points, f.Name, f.Reason)
		}
		for _, f := range i.Priority.NotEvaluated {
			fmt.Fprintf(w, "     –  %s. %s\n", f.Name, f.Reason)
		}
		fmt.Fprintln(w, "  Members:")
		for _, m := range i.Members {
			fmt.Fprintf(w, "    %s  %s  %s\n", m.Time.UTC().Format(time.RFC3339), m.Entity, m.Role)
		}
		if i.MembersOmitted > 0 {
			fmt.Fprintf(w, "    and %d less severe members not listed\n", i.MembersOmitted)
		}
		for _, a := range i.Assets {
			word := "Possibly related asset"
			if a.Touched {
				word = "Asset touched"
			}
			fmt.Fprintf(w, "  %s: %s (%s)\n", word, a.Name, a.Asset.Value)
		}
		if n := len(i.Related); n > 0 {
			fmt.Fprintf(w, "  %d more records share the session id, which the client chose; they count for nothing.\n", n)
		}
	}
	for _, s := range c.Graph.Incomplete {
		fmt.Fprintln(w, "Incomplete: "+s)
	}
}

type memberJSON struct {
	Entity    string `json:"entity"`
	Role      string `json:"role"`
	Severity  string `json:"severity"`
	Detection string `json:"detection,omitempty"`
	Time      string `json:"time"`
}

type factorJSON struct {
	Name   string `json:"name"`
	Points int    `json:"points"`
	Reason string `json:"reason"`
	Record string `json:"record,omitempty"`
}

type assetJSON struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Touched bool   `json:"touched"`
}

type incidentJSON struct {
	ID              string       `json:"id"`
	Rule            string       `json:"rule"`
	Title           string       `json:"title"`
	Agent           string       `json:"agent"`
	Session         string       `json:"session"`
	SessionVerified bool         `json:"session_verified"`
	First           string       `json:"first_seen"`
	Last            string       `json:"last_seen"`
	Severity        string       `json:"severity"`
	SeverityReason  string       `json:"severity_reason,omitempty"`
	Pending         bool         `json:"pending"`
	Priority        string       `json:"priority"`
	Points          int          `json:"priority_points"`
	Formula         string       `json:"priority_formula"`
	Factors         []factorJSON `json:"priority_factors"`
	NotEvaluated    []factorJSON `json:"priority_not_evaluated"`
	Detections      []string     `json:"detections"`
	Members         []memberJSON `json:"members"`
	MembersOmitted  int          `json:"members_omitted"`
	Related         []memberJSON `json:"related"`
	Assets          []assetJSON  `json:"assets"`
}

func membersJSON(ms []domain.IncidentMember) []memberJSON {
	out := make([]memberJSON, 0, len(ms))
	for _, m := range ms {
		out = append(out, memberJSON{Entity: m.Entity.String(), Role: m.Role, Severity: m.Severity.String(), Detection: string(m.Detection), Time: m.Time.UTC().Format(time.RFC3339Nano)})
	}
	return out
}

func factorsJSON(fs []domain.PriorityFactor) []factorJSON {
	out := make([]factorJSON, 0, len(fs))
	for _, f := range fs {
		out = append(out, factorJSON(f))
	}
	return out
}

// JSON renders the incidents as {"incidents": [...], "incomplete": [...]}.
func JSON(c app.Correlation) ([]byte, error) {
	out := struct {
		Incidents  []incidentJSON `json:"incidents"`
		Incomplete []string       `json:"incomplete"`
	}{Incidents: []incidentJSON{}, Incomplete: append([]string{}, c.Graph.Incomplete...)}
	for _, i := range c.Incidents {
		j := incidentJSON{ID: i.ID, Rule: i.Rule, Title: i.Title, Agent: i.Agent, Session: i.Session, SessionVerified: i.SessionVerified,
			First: i.First.UTC().Format(time.RFC3339Nano), Last: i.Last.UTC().Format(time.RFC3339Nano), Severity: i.Severity.String(),
			SeverityReason: i.SeverityReason, Pending: i.Pending, Priority: i.Priority.Band.String(), Points: i.Priority.Points, Formula: i.Priority.Version,
			Factors: factorsJSON(i.Priority.Factors), NotEvaluated: factorsJSON(i.Priority.NotEvaluated), Detections: []string{},
			Members: membersJSON(i.Members), MembersOmitted: i.MembersOmitted, Related: membersJSON(i.Related), Assets: []assetJSON{}}
		for _, d := range i.Detections {
			j.Detections = append(j.Detections, string(d))
		}
		for _, a := range i.Assets {
			j.Assets = append(j.Assets, assetJSON{ID: a.Asset.Value, Name: a.Name, Touched: a.Touched})
		}
		out.Incidents = append(out.Incidents, j)
	}
	return json.MarshalIndent(out, "", "  ")
}
