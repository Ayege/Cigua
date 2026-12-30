package domain

import (
	"strings"
	"time"
)

// Information-flow control (ADR-0016) and task grants (Phase 17.5).

// ToolClassName is a tool's capability class.
type ToolClassName string

// Tool classes. A tool no class matches is privileged (fail closed).
const (
	ClassRead       ToolClassName = "read"
	ClassWrite      ToolClassName = "write"
	ClassEgress     ToolClassName = "egress"     // sends data out
	ClassPrivileged ToolClassName = "privileged" // money, identity, deletion, code execution
)

// ToolClass assigns a class to tools matching server and tool globs.
type ToolClass struct {
	Server, Tool string
	Class        ToolClassName
	// WritesTo names the arguments that hold a location the tool writes (a
	// file path, a key): when such a call carries untrusted values, the
	// location becomes an untrusted value of the session (ADR-0016
	// amendment 5).
	WritesTo []string
	// ProgramArguments names the arguments that hold a program the tool runs,
	// beside the usual names (code, source): what the program does is judged,
	// not its form (ADR-0089).
	ProgramArguments []string
}

// ToolRef names one tool exactly. Server "*" is any server.
type ToolRef struct{ Server, Tool string }

// Names reports whether r names the tool.
func (r ToolRef) Names(server, tool string) bool {
	return r.Tool == tool && (r.Server == "*" || r.Server == server)
}

// OrderRule says that a call matching Server and Tool (globs) may follow only
// a result of a call of After in the same session (ADR-0096).
type OrderRule struct {
	Server, Tool string
	After        ToolRef
}

// ToolDefinition is a tool as an agent is told of it: its name and the digest
// of all the definition says. In a policy it is one a person approved.
type ToolDefinition struct {
	ToolRef
	Digest string
}

// How the definition of a called tool compares with the approved ones
// (ADR-0083). Empty: the policy approves no definitions.
const (
	DefinitionApproved = "approved"
	// DefinitionChanged: the session was given a definition of the tool that no
	// approved digest matches.
	DefinitionChanged = "changed"
	// DefinitionUnseen: the tool has an approved definition, and the guard's
	// record of this session holds none.
	DefinitionUnseen = "unseen"
	// DefinitionUnlisted: the policy approves definitions, none of this tool.
	DefinitionUnlisted = "unlisted"
)

// CallResult is a tool result as the message structure gives it: the id of the
// call it answers and the tool, when named. Its text is not here, because no
// decision reads it.
type CallResult struct{ CallID, Tool string }

// Flow modes.
const (
	FlowApprove = "approve" // default: a human decides
	FlowStrict  = "strict"  // block
	FlowMonitor = "monitor" // report only (rollout)
)

// Provenance labels segments by source (ADR-0016).
type Provenance string

// Provenance labels.
const (
	ProvTrusted   Provenance = "trusted"   // system prompt, operator configuration
	ProvUser      Provenance = "user"      // authenticated principal input
	ProvModel     Provenance = "model"     // model output and assistant history: never explains a value
	ProvUntrusted Provenance = "untrusted" // tool results, retrieval, files, other agents, extracted media
	// ProvUnknown is a prompt that holds text whose author the request does not
	// say. Flow control reads it as user input; a prompt-injection finding in it
	// counts as one in untrusted content (ADR-0088).
	ProvUnknown Provenance = "unknown"
)

// Flow match modes (ADR-0016 amendment, ADR-0040).
const (
	FlowMatchTaint     = "taint"     // default: an argument is held when it carries a value seen in untrusted content
	FlowMatchExplained = "explained" // after untrusted content, every argument must be explained by user or trusted input
)

// Argument explanation (ArgConstraint.Explain). ArgExplainExempt marks a
// prose argument that explained mode does not require to be explained; it
// falls back to taint matching, and numbers are never exempt.
// ArgExplainRequired marks an argument that must be explained in taint mode
// too, so a value the model computed after untrusted content holds the call.
// It wins over an exemption. ArgExplainSourced marks an argument that
// picks an object and may hold a value from content the session read (an
// id from a listing); a value from nowhere is still held.
const (
	ArgExplainExempt   = "exempt"
	ArgExplainRequired = "required"
	ArgExplainSourced  = "sourced"
)

// Origin marks a byte range of Content.Body whose source differs from the
// rest: model-authored history inside a prompt, tool definitions among tool
// results. Adapters report origins as facts; the core decides what they
// mean.
type Origin struct {
	Start, End int
	Kind       string // OriginModel, OriginDefinition or OriginUnknown
}

// modelRoles are the roles of model-written history across APIs (OpenAI,
// Anthropic and Bedrock "assistant", Gemini "model", Cohere "chatbot").
var modelRoles = map[string]bool{"assistant": true, "model": true, "chatbot": true}

// IsModelRole reports a message role, in any case, that marks history the
// model wrote. It is the one definition the guard adapter (which marks such
// text with OriginModel) and the core (ProvenanceOf) share.
func IsModelRole(role string) bool { return modelRoles[strings.ToLower(role)] }

// Origin kinds.
const (
	// OriginModel is text the model wrote (assistant history): it never
	// explains a value.
	OriginModel = "model"
	// OriginDefinition is a tool definition (name, description, schema).
	// Its values taint arguments (tool poisoning) but reading it does not
	// make the session untrusted: every request with tools carries one.
	OriginDefinition = "definition"
	// OriginUnknown is prompt text whose author the request does not say: a
	// body in no known format, or a role the guard does not know.
	OriginUnknown = "unknown"
)

// ProvenanceKey names one agent session's flow state.
type ProvenanceKey struct{ Agent, Session string }

// ValueHash is a keyed hash of one value seen in content. The value itself
// is never kept (SEC-08).
type ValueHash [16]byte

// ProvenanceLabel is a set of provenance labels, as bits.
type ProvenanceLabel uint8

// Provenance store labels.
const (
	// LabelUntrusted: seen in untrusted content.
	LabelUntrusted ProvenanceLabel = 1 << iota
	// LabelExplains: seen in user input or trusted instructions.
	LabelExplains
	// LabelDefinition: seen in a tool definition.
	LabelDefinition
	// LabelFlagged marks a session that read content a detector reported as a
	// prompt injection (ADR-0088). It carries no values, is always recorded
	// after LabelUntrusted, and is not agent-wide (ProvenanceView.AgentLive).
	LabelFlagged
	// LabelGuard holds what the guard itself did and saw happen in the session
	// (a call it let through, that call's result), never a value of content. It
	// does not make a session known, and is not agent-wide.
	LabelGuard
)

// ContentLabels are the labels content is recorded under.
const ContentLabels = LabelUntrusted | LabelExplains | LabelDefinition | LabelFlagged

// ProvenanceRecord is the values seen in one piece of content, under one
// label.
type ProvenanceRecord struct {
	Label  ProvenanceLabel
	Values []ValueHash
	// Sources say where values came from, for the explanation of a held
	// call. No decision reads them: a store keeps the first source of a
	// value, up to MaxSources per session and label.
	Sources []SourcedValues
}

// ProvenanceView is a session's flow state as a store reports it.
type ProvenanceView struct {
	// Live has the labels recorded within their TTL.
	Live ProvenanceLabel
	// Saturated has the live labels whose value set reached its bound:
	// some values seen were not kept.
	Saturated ProvenanceLabel
	// Labels holds, for each looked-up hash seen under a live label, those
	// labels. A hash never seen is absent.
	Labels map[ValueHash]ProvenanceLabel
	// Sources holds, for a looked-up hash seen in untrusted content or a
	// tool definition, where it was first seen, when that was kept.
	Sources map[ValueHash]ContentSource
	// Flagged are the sources whose findings marked the session.
	Flagged []ContentSource
	// AgentLive has the labels live in any session of the key's agent, this
	// one included, but for LabelFlagged and LabelGuard: a session the store has never seen (Live 0) still learns
	// that its agent read untrusted content elsewhere (ADR-0044).
	AgentLive ProvenanceLabel
}

// Grant is a task-scoped permission. Grants come from the AgentPolicy (whoever
// may edit it) or from an approver at runtime; never from the agent itself.
type Grant struct {
	// ID names the grant's use counters. A runtime grant's is a generated
	// id; an AgentPolicy grant's is "<namespace>/<policy>/<grant>", or
	// "<policy>/<grant>" for a policy without a namespace.
	ID string
	// LegacyID is the id an AgentPolicy grant's counters were written under
	// before the namespace was in ID ("<policy>/<grant>"): read so a budget
	// spent before an upgrade is not spent again, never written.
	LegacyID   string
	Name       string
	Agent      string // runtime grants: the identity granted
	Tools      []ToolRule
	TTL        time.Duration // from first use; 0: no limit
	MaxCalls   int           // 0: unlimited
	DataScopes []string
	Session    string // bind to one session (empty: any)
	GrantedBy  string
	ExpiresAt  time.Time // runtime grants: absolute expiry
}

// Quarantine stops all traffic of one agent identity (Phase 17.9).
type Quarantine struct {
	Agent  string
	Reason string
	By     string
	Since  time.Time
	Until  time.Time // zero: until lifted
	Source string    // "crd" or "api"
}

// The cold-start hold: while a guard has not read the shared quarantine store
// it blocks every agent, and the listing shows that as one entry for
// QuarantineAllAgents with source QuarantineSourceGuard.
const (
	QuarantineAllAgents   = "*"
	QuarantineSourceGuard = "guard"
)

// HoldsAll reports whether q is the cold-start hold: it blocks every agent,
// not the one it names, and it ends by itself once the store is read. No
// quarantine a person makes can have this shape: it names one exact
// identity (core/app.Quarantines.Validate) and the API sets its source.
func (q Quarantine) HoldsAll() bool {
	return q.Agent == QuarantineAllAgents && q.Source == QuarantineSourceGuard
}

// BlockReason is the reason given for blocking the agent's traffic, the same
// on every surface (guard, Scan API).
func (q Quarantine) BlockReason() string {
	return "agent " + q.Agent + " is quarantined: " + q.Reason
}
