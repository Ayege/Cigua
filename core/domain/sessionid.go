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
	SessionFromKey     SessionOrigin = "key"     // the Scan API key's task binding
	SessionFromClient  SessionOrigin = "client"  // the client's own id (sessionSource: client)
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
