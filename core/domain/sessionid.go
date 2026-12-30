package domain

import "regexp"

// Session identity (ADR-0044): flow state, plans, approvals and
// session-bound grants are kept per (agent, session id), so the session id
// must come from something the agent does not control.

// Session sources an AgentPolicy accepts (AgentPolicy.SessionSource).
const (
	// SessionSourceVerified, the default, takes a session id only from a
	// session claim signed with one of the policy's keys, the gateway, or
	// the Scan API key's task binding.
	SessionSourceVerified = "verified"
	// SessionSourceClient also takes the client's own session header or
	// field. Decisions then record session_source client.
	SessionSourceClient = "client"
)

// SessionOrigin says where a request's session id came from, or why it has
// none. Decision events record it as session_source.
type SessionOrigin string

// Session origins, in the order a session id is taken.
const (
	SessionFromClaim   SessionOrigin = "claim"   // a session claim the framework hook signed
	SessionFromGateway SessionOrigin = "gateway" // the gateway's session header (a JWT sid it verified)
	// SessionFromConnection: the downstream connection the gateway reports
	// (ADR-0044 amendment 4). The agent cannot name another connection's
	// session, but it starts a new one by reconnecting.
	SessionFromConnection SessionOrigin = "connection"
	SessionFromKey        SessionOrigin = "key"    // the Scan API key's task binding
	SessionFromClient     SessionOrigin = "client" // the client's own id (sessionSource: client)
	// SessionClientIgnored: the client named a session id that the agent's
	// policy does not accept, and no other source gave one; the request has
	// no session id.
	SessionClientIgnored SessionOrigin = "client_ignored"
	// SessionUnsigned: the agent's policy names session keys, so it expects
	// signed sessions, and the request carried no claim (nor a gateway or
	// key session). The request has no session id, and its flow state is
	// never known: dropping the claim must not reach the agent's shared
	// state (ADR-0044).
	SessionUnsigned SessionOrigin = "unsigned"
)

// Verified reports a session id the agent did not choose: a signed claim,
// the gateway (its header or the connection) or the Scan API key's task
// binding.
func (o SessionOrigin) Verified() bool {
	return o == SessionFromClaim || o == SessionFromGateway || o == SessionFromConnection || o == SessionFromKey
}

// Parent session origins (ToolCall.ParentSource; decision field
// parent_source). A parent counts when it comes from the signed claim
// (SessionFromClaim), from the client under sessionSource client
// (SessionFromClient), or from the client in a gateway or key session when
// the caller's identity was already recorded in it (ParentSeen). It is
// ignored as SessionUnsigned (the policy names session keys and the claim
// names no parent), SessionClientIgnored (the policy does not accept
// client ids) or ParentUnseen (ADR-0044 amendment).
const (
	// ParentIfSeen marks a parent the client named in a gateway or key
	// session, for the caller's own identity. The flow tracker counts it
	// only if that identity was recorded in it, and records ParentSeen or
	// ParentUnseen; decisions never carry ParentIfSeen.
	ParentIfSeen SessionOrigin = "if_seen"
	ParentSeen   SessionOrigin = "seen"
	// ParentUnseen: the caller's identity was never recorded in the parent
	// session (or the parent is another identity's); the parent is ignored.
	ParentUnseen SessionOrigin = "unseen"
)

// Lineage names the tasks that started a sub-agent's session.
// The parent's flow state counts for the session's tool calls when
// ParentSource says it does; so does each earlier actor of a signed claim.
type Lineage struct {
	// ParentAgent and ParentSession are the task that started this one.
	// app.SessionIdentity.Resolve sets them only for a parent that counts,
	// or may count (ParentIfSeen); inbound adapters set them only after
	// checking that the caller may act for ParentAgent. ParentSource says
	// where the parent came from, or why a parent the client named was
	// ignored.
	ParentAgent, ParentSession string
	ParentSource               SessionOrigin
	// Ancestors are the earlier actors of a signed session claim (its
	// nested act: the parent's parent first), each checked as the parent
	// is. Only a claim sets them (ParentSource SessionFromClaim).
	Ancestors []ProvenanceKey
	// Root is the root session a signed claim names (txn, the transaction
	// id of OAuth Transaction Tokens). It is recorded for search; flow
	// state is read through the parent and the ancestors, which name their
	// agent, and txn does not.
	Root string
}

// MaxSessionIDLen bounds a session id from any source (the AgentPolicy CRD
// bounds a grant's session the same way).
const MaxSessionIDLen = 1024

// SessionKeyNamePattern is the form of a session key name: a Kubernetes
// Secret data key that is not a dot file, since a mounted Secret volume
// holds "..data" and timestamped dot directories next to its keys. The
// AgentPolicy CRD uses the same pattern, with at most 253 characters.
const SessionKeyNamePattern = `^[A-Za-z0-9][-._A-Za-z0-9]*$`

var sessionKeyName = regexp.MustCompile(SessionKeyNamePattern)

// ValidSessionKeyName reports whether name is a valid session key name.
func ValidSessionKeyName(name string) bool {
	return len(name) <= 253 && sessionKeyName.MatchString(name)
}
