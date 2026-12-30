package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

// DecisionLog records decision events (ADR-0029). Every use case that
// decides something holds one; a nil log records nothing. Recording is best
// effort and never changes a decision: the audit log (Phase 20) is the
// record that must not be lost, this one is for search and timelines.
type DecisionLog struct {
	Publisher ports.DecisionPublisher
	Clock     ports.Clock
	IDs       ports.IDGen
	// OnError, if set, is told of every event that could not be published,
	// so a lost event is counted instead of silent. For metrics.
	OnError func(error)
}

// Record fills the id and time and publishes the event.
func (l *DecisionLog) Record(ctx context.Context, e domain.DecisionEvent) {
	if l == nil || l.Publisher == nil {
		return
	}
	if e.ID == "" && l.IDs != nil {
		e.ID = l.IDs.NewID()
	}
	if e.Time.IsZero() && l.Clock != nil {
		e.Time = l.Clock.Now()
	}
	// Agent, session, route, tool and server names and the reasons that
	// embed them come from requests: capped here, where every event enters
	// the log.
	e = e.Capped()
	if err := l.Publisher.PublishDecisions(ctx, e); err != nil && l.OnError != nil {
		l.OnError(err)
	}
}

// ArgsDigest is the sha256 of a call's canonical arguments (encoding/json
// sorts map keys). The decision log keeps it instead of the values, so two
// identical calls can be correlated without storing what was sent.
func ArgsDigest(args map[string]any) string {
	if len(args) == 0 {
		return ""
	}
	b, _ := json.Marshal(args)
	h := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(h[:])
}

// worstCoverage returns the weakest measured status among fired detections.
func worstCoverage(v domain.Verdict) string {
	rank := map[string]int{"covered": 1, "unmeasured": 2, "below-target": 3}
	worst := ""
	for _, q := range v.Coverage {
		if rank[q.Status] > rank[worst] {
			worst = q.Status
		}
	}
	return worst
}

func firedIDs(v domain.Verdict) []domain.DetectionID {
	seen := map[domain.DetectionID]bool{}
	var out []domain.DetectionID
	for _, f := range v.Findings {
		if !seen[f.DetectionID] {
			seen[f.DetectionID] = true
			out = append(out, f.DetectionID)
		}
	}
	return out
}

// verdictEvent is the part of a decision event every verdict fills.
func verdictEvent(kind domain.DecisionKind, v domain.Verdict) domain.DecisionEvent {
	return domain.DecisionEvent{Kind: kind, Action: v.Action, Control: v.Control, RequestID: v.RequestID,
		Profile: v.Profile, DecisionID: v.DecisionID, Detections: firedIDs(v), CoverageStatus: worstCoverage(v), Reasons: v.Reasons}
}

func inspectionEvent(c domain.Content, v domain.Verdict) domain.DecisionEvent {
	e := verdictEvent(domain.KindInspection, v)
	e.Agent, e.Route, e.Session = c.Attributes[AttrAgent], c.Attributes["route"], c.Attributes[AttrSession]
	e.Protocol, e.Direction = c.Protocol, c.Direction
	e.Tool, e.Server = c.Attributes["tool"], c.Attributes["server"]
	e.Provenance = c.Attributes[AttrProvenance]
	e.SessionSource = domain.SessionOrigin(c.Attributes[AttrSessionSource])
	e.UntrustedInputs = c.UntrustedInputs
	return e
}

func toolCallEvent(call domain.ToolCall, v domain.Verdict, cf callFacts) domain.DecisionEvent {
	e := verdictEvent(domain.KindToolCall, v)
	e.Agent, e.Session, e.Server, e.Tool = call.Agent, call.Session, call.Server, call.Tool
	e.Protocol, e.Direction = call.Protocol, domain.DirectionToolCall
	e.ArgsDigest = ArgsDigest(call.Arguments)
	e.ToolClass, e.Untrusted, e.FlowMode = cf.flow.Class, cf.flow.Untrusted, cf.mode
	e.TaintedName, e.TaintedArgs = cf.flow.TaintedName, cf.flow.TaintedArgs
	e.Destinations, e.OffAllowlist, e.FlowHits = cf.flow.Destinations, cf.flow.OffAllowlist, cf.hits
	e.FlowMatch, e.UnexplainedArgs, e.FlowSaturated, e.NoSession = cf.flow.Match, cf.flow.UnexplainedArgs, cf.flow.Saturated, cf.flow.NoSession
	e.UnsourcedIDs = cf.flow.UnsourcedIDs
	e.UnknownSession, e.SessionSource, e.ParentSource = cf.flow.UnknownSession, call.SessionSource, cf.flow.ParentSource
	e.ParentAgent, e.ParentSession, e.RootSession = call.ParentAgent, call.ParentSession, call.Root
	if cf.flow.StoreError {
		e.ProvenanceError = "lookup"
	}
	e.OffPlan, e.GrantID, e.ApprovalID = cf.offPlan, cf.grantID, v.ApprovalID
	e.UntrustedInputs = call.UntrustedInputs
	return e
}

// RecordVerdict records a verdict on c that no use case reached: the guard
// itself refused or flagged the exchange (a quarantine, an unreadable body, a
// rate limit). Such a rule is deterministic, so the control is the policy
// unless the verdict names one.
func (l *DecisionLog) RecordVerdict(ctx context.Context, c domain.Content, v domain.Verdict) {
	e := inspectionEvent(c, v)
	if e.RequestID == "" {
		e.RequestID = c.RequestID
	}
	if e.Control == "" {
		e.Control = domain.ControlPolicy
	}
	l.Record(ctx, e)
}

// callEvent is a state-change event about one tool call (approvals).
func callEvent(kind domain.DecisionKind, call domain.ToolCall, action domain.Action) domain.DecisionEvent {
	return domain.DecisionEvent{Kind: kind, Action: action, Control: domain.ControlApproval, RequestID: call.RequestID, Agent: call.Agent,
		Session: call.Session, SessionSource: call.SessionSource, Server: call.Server, Tool: call.Tool, Protocol: call.Protocol, Direction: domain.DirectionToolCall,
		ArgsDigest: ArgsDigest(call.Arguments)}
}
