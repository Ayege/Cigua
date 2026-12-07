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
)

// Session resolves the session id of a request from agent under the
// agent's AgentPolicy (app.SessionIdentity.Resolve with e.Sessions). An
// identity no AgentPolicy covers keeps the client's session id (origin
// client): flow control, plans, approvals and grants all need a policy, and
// what remains (multi-turn assessment, the broker's task) took the client's
// id before ADR-0044 too.
func (e *Engine) Session(agent string, in app.SessionSources) (string, domain.SessionOrigin, error) {
	pol, ok := domain.AgentPolicy{}, false
	if e.AgentPolicy != nil {
		pol, ok = e.AgentPolicy(agent)
	}
	if !ok {
		pol = domain.AgentPolicy{SessionSource: domain.SessionSourceClient}
	}
	return e.Sessions.Resolve(pol, agent, in)
}

// RefuseSession is the outcome for a request whose session claim or id
// Session refused: 403, never forwarded.
func (e *Engine) RefuseSession(m Meta, err error) Outcome {
	return e.refuse(m, DetectFormat(m.Path, nil), domain.DirectionPrompt, http.StatusForbidden, err.Error())
}
