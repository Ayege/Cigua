package domain

import (
	"fmt"
	"strings"
	"time"
)

// EntityKind names what a node of the entity graph stands for (ADR-0081).
type EntityKind string

// Entity kinds. An inspection is a decision on content the guard read; a
// call is a tool-call decision.
const (
	EntityAsset      EntityKind = "asset"
	EntityFinding    EntityKind = "finding"
	EntityAgent      EntityKind = "agent"
	EntitySession    EntityKind = "session"
	EntityCall       EntityKind = "call"
	EntityInspection EntityKind = "inspection"
	EntityApproval   EntityKind = "approval"
	EntityIncident   EntityKind = "incident"
)

// EntityKinds lists the kinds in the order a view shows them.
var EntityKinds = []EntityKind{EntityAsset, EntityAgent, EntitySession, EntityInspection, EntityCall, EntityApproval, EntityFinding, EntityIncident}

// EntityID is the canonical id of one entity: its kind and the key the kind
// is known by (an asset id, a finding id, a SPIFFE id, agent and session, a
// decision event id, an approval id, an incident id).
type EntityID struct {
	Kind  EntityKind
	Value string
}

// String is the id as "kind:value".
func (e EntityID) String() string { return string(e.Kind) + ":" + e.Value }

// IsZero reports an empty id.
func (e EntityID) IsZero() bool { return e.Kind == "" && e.Value == "" }

// ParseEntityID reads "kind:value". The kind must be a known one.
func ParseEntityID(s string) (EntityID, error) {
	k, v, ok := strings.Cut(s, ":")
	if !ok || v == "" {
		return EntityID{}, fmt.Errorf("entity id %q is not kind:value", s)
	}
	for _, known := range EntityKinds {
		if EntityKind(k) == known {
			return EntityID{Kind: known, Value: v}, nil
		}
	}
	return EntityID{}, fmt.Errorf("entity id %q has an unknown kind", s)
}

// SessionEntity is the id of one agent's session. The agent is part of it:
// two agents that name the same session id never share a node.
func SessionEntity(agent, session string) EntityID {
	return EntityID{Kind: EntitySession, Value: agent + "/" + session}
}

// KeyStrength says who chose the key an edge was joined on (ADR-0081 §1.2).
type KeyStrength string

// A strong key is one Cigua computed or a verified party set. A weak key is
// one a request, a file or a workload owner chose: it suggests and never
// merges, raises a priority or marks an asset as touched.
const (
	KeyStrong KeyStrength = "strong"
	KeyWeak   KeyStrength = "weak"
)

// Weakest returns the weaker of two strengths.
func Weakest(a, b KeyStrength) KeyStrength {
	if a == KeyWeak || b == KeyWeak {
		return KeyWeak
	}
	return KeyStrong
}

// EdgeKind names a relation between two entities.
type EdgeKind string

// Edge kinds, each from its first entity to its second.
const (
	EdgeHasFinding   EdgeKind = "has_finding"   // asset -> finding
	EdgeActedIn      EdgeKind = "acted_in"      // agent -> session
	EdgeMade         EdgeKind = "made"          // session (or agent) -> call
	EdgeRead         EdgeKind = "read"          // session (or agent) -> inspection
	EdgeReportedIn   EdgeKind = "reported_in"   // session (or agent) -> finding
	EdgeSameRequest  EdgeKind = "same_request"  // call or inspection -> finding
	EdgeHeldAs       EdgeKind = "held_as"       // call (or session) -> approval
	EdgeArgumentFrom EdgeKind = "argument_from" // call or approval -> the inspection or finding of a source
	EdgeMarkedBy     EdgeKind = "marked_by"     // call or approval -> the finding that marked the session
	EdgeRunsAs       EdgeKind = "runs_as"       // asset -> agent
	EdgeServes       EdgeKind = "serves"        // asset (MCP server) -> call
	EdgeGroups       EdgeKind = "groups"        // incident -> member
	EdgeTouches      EdgeKind = "touches"       // incident -> asset
)

// EdgeEvidence is why an edge exists: the key that joined its ends, the key's
// value, and the record that carries it. It holds names, ids and times,
// never an argument value or content.
type EdgeEvidence struct {
	Key    string    // "asset_id", "request_id and agent", "approval id", "argument"
	Value  string    // the key's value
	Record string    // id of the record that carries the key
	Time   time.Time // when that record was written; zero when unknown
	Note   string    // a sentence for a person; names from the traffic are cut and cleaned
}

// Edge is one relation with its evidence.
type Edge struct {
	Kind     EdgeKind
	From, To EntityID
	Strength KeyStrength
	Evidence []EdgeEvidence
}

// Node is one entity as the graph shows it.
type Node struct {
	ID    EntityID
	Label string // a short name; text from the traffic is cut and cleaned
	// Severity is a finding's severity, or the worst severity of the
	// detections a decision fired; SeverityUnknown otherwise.
	Severity Severity
	// Status is the state of the entity in a word: a decision's action, an
	// approval's status, a finding's detection id.
	Status string
	Time   time.Time
	// Notes are sentences about the entity that no edge carries, such as
	// why a held argument has no source.
	Notes []string
}

// IncidentMember is one record an incident groups.
type IncidentMember struct {
	Entity    EntityID
	Role      string // why it is a member, in a few words
	Severity  Severity
	Detection DetectionID // a finding's detection; the first detection of a decision
	Time      time.Time
}

// IncidentAsset is an asset an incident reaches. Touched is true only when
// every edge on the way was joined on a strong key.
type IncidentAsset struct {
	Asset    EntityID
	Name     string
	Touched  bool
	Evidence []EdgeEvidence
}

// PriorityFactor is one named part of an incident's priority.
type PriorityFactor struct {
	Name   string
	Points int
	Reason string // one plain sentence
	Record string // the record that earned the points, when one did
}

// PriorityVersion is the version of the priority formula. A change of
// factors or points is a new version.
const PriorityVersion = "v1"

// Priority is an incident's explained score (ADR-0081 §2.6): every factor
// adds, and each is listed with what earned it.
type Priority struct {
	Version string
	Points  int
	Band    Severity // low, medium, high or critical
	Factors []PriorityFactor
	// NotEvaluated are factors of the formula that could not be computed
	// from the records at hand, each with the reason. They add nothing.
	NotEvaluated []PriorityFactor
}

// Incident groups the records of one attack (ADR-0081 §2.5). It holds ids,
// names, counts and times, never content.
type Incident struct {
	ID      string
	Rule    string
	Title   string
	Agent   string
	Session string
	// SessionVerified is false when the client chose the session id: the
	// members were then grouped by recorded evidence only.
	SessionVerified bool
	First, Last     time.Time
	Severity        Severity
	// SeverityReason is set when no member carries a severity.
	SeverityReason string
	Members        []IncidentMember
	// MembersOmitted counts members past the bound; the most severe are kept.
	MembersOmitted int
	// Related are records that only a weak key ties to the incident (the
	// same client-named session). They are suggestions: they count for no
	// severity and no priority.
	Related  []IncidentMember
	Assets   []IncidentAsset
	Priority Priority
	// Pending is true while a held call of the incident waits for a person.
	Pending bool
	// Detections are the members' detection ids, in first-seen order.
	Detections []DetectionID
}

// Entity is the incident's id in the graph.
func (i Incident) Entity() EntityID { return EntityID{Kind: EntityIncident, Value: i.ID} }

// WorstMember is the highest severity among the members.
func (i Incident) WorstMember() Severity {
	worst := SeverityUnknown
	for _, m := range i.Members {
		if m.Severity > worst {
			worst = m.Severity
		}
	}
	return worst
}

// Holds reports the two invariants of an incident: its severity is never
// below a member's, and its priority band is never below its severity.
func (i Incident) Holds() bool {
	return i.Severity >= i.WorstMember() && i.Priority.Band >= i.Severity
}
