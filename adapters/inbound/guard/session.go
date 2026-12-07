package guard

import (
	"net/http"

	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
)

// Session identity (ADR-0044), shared by the ext_proc server, the local
// guard and the Scan API: each reads the session ids a request offers
// (app.SessionSources) and asks Engine.Session once, before anything is
// inspected.

// Session request headers.
const (
	// SessionClaimHeader carries a session claim the framework hook signed.
	// It is removed before the request is forwarded.
	SessionClaimHeader = "X-Cigua-Session-Claim"
	// ClientSessionHeader is the session id the client chose itself; it
	// counts only under AgentPolicy sessionSource: client.
	ClientSessionHeader = "X-Cigua-Session"
	// ClientParentHeader is the parent session the client named; it counts
	// as app.SessionIdentity.Resolve says (B235).
	ClientParentHeader = "X-Cigua-Parent-Session"
)

// Session resolves the session of a request from agent under the agent's
// AgentPolicy (app.SessionIdentity.Resolve with e.Sessions), and the parent
// session that counts for its tool calls. An identity no AgentPolicy covers
// keeps the client's session id and parent (origin client): flow control,
// plans, approvals and grants all need a policy, and what remains
// (multi-turn assessment, the broker's task) took the client's id before
// ADR-0044 too.
func (e *Engine) Session(agent string, in app.SessionSources) (app.Session, error) {
	pol, ok := domain.AgentPolicy{}, false
	if e.AgentPolicy != nil {
		pol, ok = e.AgentPolicy(agent)
	}
	if !ok {
		pol = domain.AgentPolicy{SessionSource: domain.SessionSourceClient}
	}
	return e.Sessions.Resolve(pol, agent, in, e.AgentPolicy)
}

// SetSession records a resolved session (Engine.Session) in m.
func (m *Meta) SetSession(s app.Session) {
	m.Session, m.SessionSource = s.ID, s.Origin
	m.ParentAgent, m.ParentSession, m.ParentSource = s.ParentAgent, s.Parent, s.ParentOrigin
}

// RefuseSession is the outcome for a request whose session claim or id
// Session refused: 403, never forwarded.
func (e *Engine) RefuseSession(m Meta, err error) Outcome {
	return e.refuse(m, DetectFormat(m.Path, nil), domain.DirectionPrompt, http.StatusForbidden, err.Error())
}
