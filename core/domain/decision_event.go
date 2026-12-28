package domain

import "time"

// DecisionEvent is one recorded decision (ADR-0029): an inspection verdict,
// a tool-call decision, or a change to approvals, grants, plans or
// quarantines. It is what the activity log and the decision views query.
//
// It never holds content: no prompt text, no argument values (only their
// digest), no evidence. Findings carry the redacted evidence.
type DecisionEvent struct {
	ID   string
	Time time.Time
	Kind DecisionKind
	// Action is the decision taken (or, for state changes, the action the
	// change implies: block for a quarantine, allow for a grant).
	Action Action
	// Control is the kind of control that decided (ADR-0018): flow,
	// policy, approval or detector.
	Control string

	RequestID, Session, Agent, Route string
	Protocol                         Protocol
	Direction                        Direction
	Profile                          string
	DecisionID                       string // policy decision id

	// Tool calls.
	Server, Tool string
	ToolClass    ToolClassName
	ArgsDigest   string // sha256 of the canonical arguments, never the values
	// Flow facts (ADR-0016): the flow mode of the policy, whether the
	// session had read untrusted content, whether the tool's name and which
	// arguments came from it, the destinations found in the arguments and
	// those outside the egress allowlist, and the flow rule's hits (also in
	// monitor mode, where they do not decide).
	FlowMode     string
	Untrusted    bool
	TaintedName  bool
	TaintedArgs  []string
	Destinations []string
	OffAllowlist []string
	FlowHits     []string
	// FlowMatch is the policy's match mode (taint, explained);
	// UnexplainedArgs the arguments no user input, trusted instruction or
	// policy constant explains (after untrusted content); UnsourcedIDs the
	// arguments holding an identifier or e-mail address no content the
	// session read carries (taint mode holds them); FlowSaturated is set
	// when the session's flow state reached its bound, so every argument
	// counted as tainted; NoSession when the call carried no session id.
	FlowMatch       string
	UnexplainedArgs []string
	UnsourcedIDs    []string
	FlowSaturated   bool
	NoSession       bool
	// UnknownSession is set for a call in a session the guard never saw,
	// after the agent read untrusted content in another session; and
	// SessionSource says where the session id came from (ADR-0044).
	UnknownSession bool
	SessionSource  SessionOrigin
	// ParentSource says where a tool call's parent session came from, or
	// why it was ignored: claim, client, seen; unsigned,
	// client_ignored, unseen. Empty when no parent was named.
	ParentSource SessionOrigin
	// ParentAgent and ParentSession are the parent a tool call named, when
	// it counts or may count; RootSession is the root session a signed
	// claim names (txn). They are search keys for a sub-agent's decisions.
	ParentAgent, ParentSession, RootSession string
	// UntrustedInputs are request headers the guard did not read because
	// no authenticated gateway set them, as "name=value" (ADR-0042,
	// ADR-0043): a client's x-cigua-route or x-cigua-peer, or identity
	// headers from a peer that is not the gateway. Nothing matched them.
	UntrustedInputs []string
	// Provenance is the label of inspected content (inspection events):
	// trusted, user, model or untrusted.
	Provenance string
	// ProvenanceError is set when the flow state could not be recorded
	// (inspection) or read (tool call); both fail closed.
	ProvenanceError string
	OffPlan         bool
	GrantID         string
	ApprovalID      string

	// Detections fired, and the worst coverage status among the detectors
	// that fired them ("covered", "below-target", "unmeasured").
	Detections     []DetectionID
	CoverageStatus string
	Reasons        []string

	// Actor is who made a state change (an approver key name or an
	// AgentPolicy); empty for automatic decisions.
	Actor string
	// DecidedBy is the person an approver key names as having made an
	// approval decision (Approval.DecidedBy); empty otherwise.
	DecidedBy string

	// Detector is the detector plugin an event is about: the shadow
	// detector of a shadow disagreement (ADR-0035) or the detector of a
	// Bench regression. LiveAction is the action actually taken when Action
	// is what a shadow detector would have decided.
	Detector   string
	LiveAction Action

	// A2ADelegatedBy names the AgentPolicy whose a2a.delegates let the
	// caller use an A2A context or task another identity owns, on an
	// a2a_delegated event (ADR-0048 amendment 3).
	A2ADelegatedBy string
}

// Controls that decide (ADR-0018). Flow, policy and approval are
// deterministic; detector is probabilistic.
const (
	ControlFlow     = "flow"
	ControlPolicy   = "policy"
	ControlApproval = "approval"
	ControlDetector = "detector"
)

// DecisionKind classifies decision events.
type DecisionKind string

// Decision kinds.
const (
	KindInspection        DecisionKind = "inspection"
	KindToolCall          DecisionKind = "tool_call"
	KindApprovalRequested DecisionKind = "approval_requested"
	KindApprovalDecided   DecisionKind = "approval_decided"
	KindApprovalUsed      DecisionKind = "approval_used"
	KindGrantCreated      DecisionKind = "grant_created"
	KindGrantUsed         DecisionKind = "grant_used"
	KindPlanSubmitted     DecisionKind = "plan_submitted"
	KindQuarantined       DecisionKind = "quarantined"
	KindReleased          DecisionKind = "released"
	// KindQuarantineEnded is one quarantine of an agent ending (expired,
	// deleted by its owner, or lifted) while another still holds the agent:
	// the agent is not released.
	KindQuarantineEnded DecisionKind = "quarantine_ended"
	// Alerting (ADR-0030).
	KindSuppressionCreated DecisionKind = "suppression_created"
	KindSuppressionRemoved DecisionKind = "suppression_removed"
	KindAlertFired         DecisionKind = "alert_fired"
	// Detector lifecycle (ADR-0035): a shadow detector would have decided
	// differently from the live detectors; a scheduled Bench run failed its
	// gate against the baseline scorecard.
	KindShadowDisagreement DecisionKind = "shadow_disagreement"
	KindBenchRegression    DecisionKind = "bench_regression"
	// KindA2ADelegated: an exchange used A2A ids of another identity whose
	// AgentPolicy lists the caller as a delegate (ADR-0048 amendment 3).
	KindA2ADelegated DecisionKind = "a2a_delegated"
	// KindScanFailed: a requested scan of an artifact did not complete,
	// because a scanner failed or none handles the artifact's kind, so the
	// artifact is not known to be clean.
	KindScanFailed DecisionKind = "scan_failed"
)
