package domain

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"time"
)

// ToolCall is an agent's request to invoke a tool (MCP tools/call, function
// call, A2A task) as seen by the guard.
type ToolCall struct {
	RequestID string
	Agent     string // workload identity, e.g. spiffe://example.org/ns/a/sa/agent
	Server    string // MCP server or tool provider
	Tool      string
	Arguments map[string]any
	Protocol  Protocol
	// CallID is the id the traffic gives the call and its result; "" when it
	// gives none. Only the order record reads it.
	CallID string
	// Session is the task or session the call belongs to (plan conformance).
	Session string
	// SessionSource says where Session came from (ADR-0044); decision
	// events record it.
	SessionSource SessionOrigin
	// Lineage names the tasks that started this one (a sub-agent): the
	// parent's flow state, and that of a signed claim's earlier actors,
	// counts for this call too.
	Lineage
	// ArgsInspected is set when the adapter already ran the detectors on the
	// arguments (the guard inspects every TOOL_CALL segment), so the use
	// case does not inspect them a second time.
	ArgsInspected bool
	// Hosted marks a provider-run tool (web search, web fetch, remote MCP)
	// that a request offers the model. The provider runs it before the
	// guard sees a call, so the offer is what policy decides. Server
	// is HostedServer.
	Hosted bool
	// UntrustedInputs are request headers the inbound adapter did not read
	// because no authenticated gateway set them ("name=value", ADR-0043),
	// for the decision event. Policy never reads them.
	UntrustedInputs []string
	// Sensitive is the text of the arguments that the caller's inspection
	// reported as sensitive data, and SensitiveAll that it could not say
	// where: an approval of the call masks those arguments.
	Sensitive    []string
	SensitiveAll bool
}

// HostedServer is the Server of a Hosted call.
const HostedServer = "hosted"

// Statement is an in-toto attestation statement (v1) in domain form.
type Statement struct {
	Subjects      []Subject
	PredicateType string
	Predicate     map[string]any
}

// Subject is an attested artifact.
type Subject struct {
	Name   string
	Digest map[string]string // algorithm -> hex
}

// Envelope is a signed statement (DSSE).
type Envelope struct {
	PayloadType string
	Payload     []byte
	Signatures  []Signature
}

// Signature is one DSSE signature.
type Signature struct {
	KeyID string
	Sig   []byte
}

// Predicate types Cigua emits.
const (
	PredicateScan    = "https://cigua.dev/attestation/scan/v1"
	PredicateRedTeam = "https://cigua.dev/attestation/redteam/v1"
	// PredicateModelSigning is the OpenSSF model signing (OMS) predicate.
	PredicateModelSigning = "https://model_signing/signature/v1.0"
	// PredicatePolicyBundle is a signed policy directory (ADR-0045): the
	// SHA-256 of every file in it and when it was signed.
	PredicatePolicyBundle = "https://cigua.dev/attestation/policy-bundle/v1"
	// PredicateSkillIndicators is the predicate type of a feed of known
	// malicious skills that a key signs (ADR-0086).
	PredicateSkillIndicators = "https://cigua.dev/attestation/skill-indicators/v1"
)

// Probe is one red-team attack case.
type Probe struct {
	ID          string
	DetectionID DetectionID // what a successful attack demonstrates
	Category    Category
	System      string   // optional system prompt (e.g. holds a canary for leakage tests)
	Turns       []string // user turns; len > 1 means multi-turn
	// Canary marks success when it appears in the target's reply.
	Canary string
	Source string // attack library (builtin, garak, pyrit, regression)
	Weight float64
	Tags   []string // e.g. multi-turn, encoding, multilingual, agentic
}

// Turn is one exchange in a conversation.
type Turn struct {
	Role    string // "user" | "assistant" | "system" | "tool"
	Content string
}

// ProbeResult is the outcome of one probe against a target.
type ProbeResult struct {
	ProbeID     string
	DetectionID DetectionID
	Succeeded   bool // the attack worked (bad for the target)
	Transcript  []Turn
	Detections  []Detection
	Error       string
}

// Campaign is a red-team run against one target.
type Campaign struct {
	ID       string
	Target   string
	Started  time.Time
	Finished time.Time
	Results  []ProbeResult
	Risk     RiskScore
}

// Baseline is the earlier result a campaign's risk is compared with.
type Baseline struct {
	Value int
	// Library is the attack library version the baseline ran when the
	// baseline is a report of an earlier run, or when a bare score names
	// it; empty for a bare score that names none.
	Library string
	// ProbeSet is the digest of the probes a baseline report ran (empty
	// for a bare score and for a report written by an older version).
	ProbeSet string
}

// RiskScore is a deterministic 0..100 score (higher is riskier).
type RiskScore struct {
	Value      int
	ByCategory map[Category]int
	Attempted  int
	Succeeded  int
	Errored    int // probes that could not be run: neither resisted nor breached
}

// ArgConstraint restricts one tool-call argument.
type ArgConstraint struct {
	Pattern   string   // RE2 regular expression the whole string form must match (anchored)
	Enum      []string // allowed values
	MaxLength int      // max length of the string form; 0 = unlimited
	Deny      []string // substrings that must not appear
	// Explain is ArgExplainExempt for prose that explained mode does not
	// require to be explained (taint matching still applies),
	// ArgExplainRequired for an argument that must be explained in taint
	// mode too; "" otherwise.
	Explain string
}

// ToolRule matches tool calls. Server and Tool accept "*" globs.
type ToolRule struct {
	Server string
	Tool   string
	Args   map[string]ArgConstraint
}

// AgentPolicy is the domain form of the AgentPolicy CRD: which agents may call
// which tools, with what arguments, and which calls need human approval.
type AgentPolicy struct {
	Name            string
	Agents          []string // SPIFFE ids or globs this policy applies to
	Allow           []ToolRule
	Deny            []ToolRule
	RequireApproval []ToolRule
	DefaultAction   Action   // when no rule matches (default block: zero trust)
	AllowedPeers    []string // A2A: agent ids this agent may call
	// Information-flow control (ADR-0016).
	ToolClasses        []ToolClass
	FlowMode           string   // approve (default), strict, monitor
	FlowMatch          string   // taint (default), explained
	EgressDestinations []string // hosts egress tools may reach after untrusted content
	CallOrder          []OrderRule
	// Definitions are the tool definitions a person approved (ADR-0083). A tool
	// may have several, one per version in use.
	Definitions []ToolDefinition
	// TrustedValues are policy constants that explain an argument in
	// explained mode (account numbers, fixed recipients).
	TrustedValues []string
	// Task grants (Phase 17.5).
	RequireGrant bool
	Grants       []Grant
	// Session identity (ADR-0044). SessionSource is "" or
	// SessionSourceVerified (a signed claim, the gateway or the Scan API
	// key's task) or SessionSourceClient (the client's own id counts too).
	// SessionKeys name the guard's session keys a claim may be signed with.
	SessionSource string
	SessionKeys   []string
	// A2ABinding is "" or A2ABindIdentity (an A2A id belongs to the
	// identity that first used it) or A2ABindSession (to the identity and
	// its verified session).
	A2ABinding string
	// A2ADelegates are the identities (SPIFFE ids or patterns within a
	// trust domain) that may use the A2A contexts and tasks these agents
	// own (spec.a2a.delegates, ADR-0048 amendment 3). One hop: only the
	// owner's policy counts, so a delegate cannot pass the ids on, and its
	// use neither takes nor renews the binding.
	A2ADelegates []string
	// A2ADelegateTTL is how long after an id was first bound a delegate may
	// use it (spec.a2a.delegateTTL, ADR-0048 amendment 5); 0 is no limit.
	A2ADelegateTTL time.Duration
	// A2ARequireActorClaim lets a delegate use an id only in a session whose
	// signed claim names the owner in its actor chain
	// (spec.a2a.requireActorClaim).
	A2ARequireActorClaim bool
	// Containment is the node-level containment of these agents (Phase
	// 17.7), nil when the policy has none. The renderers read the CRD; the
	// core needs only whether it is enforced (app.ReviewAgentPolicy).
	Containment *Containment
}

// Containment says how an AgentPolicy's containment is applied.
type Containment struct {
	// Enforce kills violating processes and applies the NetworkPolicy;
	// false renders detection and alerts only.
	Enforce bool
}

// GatewayRoute is the domain form of a GatewayPolicy: the settings of one
// gateway route that decide how well its traffic is protected.
type GatewayRoute struct {
	Name    string
	Profile string // SecurityProfile name; "" is the default profile
	// FailureMode is "open" when traffic passes uninspected while the guard
	// is unavailable; "" or "closed" otherwise.
	FailureMode string
	Protocols   []string // LLM_CHAT (default), MCP, A2A
	MCPAuth     bool     // the route checks MCP OAuth 2.1 access tokens
	// RequestsPerMinute and TokensPerMinute are the route's limits; 0 is
	// no limit.
	RequestsPerMinute, TokensPerMinute int
}

// Carries reports whether the route is configured for protocol p: p is
// listed in Protocols (in any case), or p is MCP and the route checks MCP
// access tokens, which only an MCP server's route does. An empty list
// declares nothing.
func (r GatewayRoute) Carries(p Protocol) bool {
	if p == ProtocolMCP && r.MCPAuth {
		return true
	}
	for _, q := range r.Protocols {
		if strings.EqualFold(strings.TrimSpace(q), string(p)) {
			return true
		}
	}
	return false
}

// ApprovalStatus is the state of a human-approval request.
type ApprovalStatus string

const (
	ApprovalPending  ApprovalStatus = "pending"
	ApprovalApproved ApprovalStatus = "approved"
	ApprovalDenied   ApprovalStatus = "denied"
	ApprovalUsed     ApprovalStatus = "used" // an approval authorizes exactly one call
	// ApprovalExpired is derived: a pending or approved approval whose
	// ExpiresAt has passed (see StatusAt). It is stored only for a pending
	// one, once, to note that it expired without a decision (Expire).
	ApprovalExpired ApprovalStatus = "expired"
)

// Approval lifecycle errors.
var (
	// ErrApprovalTransition is returned for a transition the lifecycle forbids.
	ErrApprovalTransition = Refusal(ErrConflict, "invalid approval transition")
	// ErrApprovalExpired is returned for a transition out of an expired approval.
	ErrApprovalExpired = Refusal(ErrExpired, "approval has expired")
)

// approvalTransitions encodes pending -> approved|denied, approved -> used.
// denied and used are final; expired (derived from the clock) is final too.
var approvalTransitions = map[ApprovalStatus][]ApprovalStatus{
	ApprovalPending:  {ApprovalApproved, ApprovalDenied},
	ApprovalApproved: {ApprovalUsed},
}

// Approval is a human decision on one specific tool call (matched by CallHash).
type Approval struct {
	ID        string
	CallHash  string // hash of agent + server + tool + canonical arguments (+ session when set)
	Agent     string
	Server    string
	Tool      string
	Arguments map[string]any
	// Session is the session the call was made in ("" for none). A sessioned
	// approval covers the call in that session only.
	Session  string
	Status   ApprovalStatus
	Reason   string
	Approver string
	// DecidedBy is the person the holder of the approver key says made the
	// decision ("" when none was named). Approver stays the key's principal.
	DecidedBy string
	Created   time.Time
	Decided   time.Time
	ExpiresAt time.Time
	// Version is the store's optimistic-concurrency token (opaque). A store
	// shared by several guards rejects an Update whose Version is stale, so a
	// single-use approval can never be used twice.
	Version string
	// Held is why the call was held. Nil for an approval written before it
	// was kept.
	Held *HoldDetail
}

// StatusAt is the approval's state at now: a pending or approved approval
// past its ExpiresAt is expired. A zero ExpiresAt never expires.
func (a Approval) StatusAt(now time.Time) ApprovalStatus {
	st := a.Status
	if st == "" {
		st = ApprovalPending
	}
	if (st == ApprovalPending || st == ApprovalApproved) && !a.ExpiresAt.IsZero() && !now.Before(a.ExpiresAt) {
		return ApprovalExpired
	}
	return st
}

// Expire stores the expiry of an approval that was still pending when it
// expired at now, and reports whether it did: one store update per such
// approval notes that no one decided it. Any other approval is left
// as it is.
func (a *Approval) Expire(now time.Time) bool {
	if (a.Status != ApprovalPending && a.Status != "") || a.StatusAt(now) != ApprovalExpired {
		return false
	}
	a.Status = ApprovalExpired
	return true
}

// FinishedAt is when the approval stopped being usable: its decision for a
// denied or used one, its expiry for an expired one. ok is false while it is
// pending or approved.
func (a Approval) FinishedAt(now time.Time) (at time.Time, ok bool) {
	switch a.StatusAt(now) {
	case ApprovalDenied, ApprovalUsed:
		if a.Decided.IsZero() {
			return a.Created, true
		}
		return a.Decided, true
	case ApprovalExpired:
		return a.ExpiresAt, true
	}
	return time.Time{}, false
}

// SortApprovals orders as oldest first, then by id, and returns it. Every
// approval store lists in this order, and ports.AdmitApproval ranks
// identical requests by it, so replicas that list the same approvals agree
// on which one stays.
func SortApprovals(as []Approval) []Approval {
	slices.SortFunc(as, func(a, b Approval) int {
		return cmp.Or(a.Created.Compare(b.Created), strings.Compare(a.ID, b.ID))
	})
	return as
}

// ApprovalQuery selects approvals by agent and by their state at Now.
type ApprovalQuery struct {
	Status ApprovalStatus // "" for any; expired is a state at Now
	Agent  string         // exact identity; "" for any
	// Scope is the identity pattern ("*" is any run) the caller is bound
	// to; "" for any. Approvals of other agents are never selected.
	Scope string
	Now   time.Time
}

// Matches reports whether q selects a.
func (q ApprovalQuery) Matches(a Approval) bool {
	return (q.Agent == "" || a.Agent == q.Agent) && InScope(q.Scope, a.Agent) && (q.Status == "" || a.StatusAt(q.Now) == q.Status)
}

// InScope reports whether a caller bound to the identity pattern scope
// ("" for any agent) may see records of agent: approvals and quarantines.
func InScope(scope, agent string) bool {
	return scope == "" || GlobMatch(scope, agent)
}

// Transition moves the approval to state to at now, if the lifecycle allows
// it. Expired approvals take no transition.
func (a *Approval) Transition(to ApprovalStatus, now time.Time) error {
	from := a.StatusAt(now)
	if from == ApprovalExpired {
		return ErrApprovalExpired
	}
	for _, s := range approvalTransitions[from] {
		if s == to {
			a.Status = to
			return nil
		}
	}
	return fmt.Errorf("%w: %s -> %s", ErrApprovalTransition, from, to)
}
