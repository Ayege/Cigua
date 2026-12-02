package guard

import (
	"context"
	"net/http"
	"strings"

	"github.com/thureon/thureon/core/domain"
	"github.com/thureon/thureon/core/ports"
)

// Upstream credential injection (Phase 17.1). On a route configured with an
// audience, the agent never holds the upstream credential: the guard asks
// the credential broker for a short-lived, audience-bound credential for
// this agent, tool and task, removes whatever credential the agent sent, and
// sets the minted one on the forwarded request. Minting fails closed: no
// credential, no request (SEC-01).

// CredentialRoute says which upstream a route's credential is for.
type CredentialRoute struct {
	Audience string
}

// injectCredential runs after inspection, for requests that will be
// forwarded. The credential value only ever lives in Outcome.SetHeaders.
func (e *Engine) injectCredential(ctx context.Context, m Meta, p *parsed, out *Outcome) {
	if e.Broker == nil || e.CredentialRoute == nil || out.Action == domain.ActionBlock || out.Action == domain.ActionRequireApproval {
		return
	}
	cr, ok := e.CredentialRoute(m.Route)
	if !ok || cr.Audience == "" {
		return
	}
	tool := ""
	if len(p.calls) > 0 {
		tool = p.calls[0].tool
	}
	task := m.Session
	if task == "" {
		task = m.RequestID
	}
	cred, err := e.Broker.Mint(ctx, ports.MintRequest{Agent: m.Agent, Audience: cr.Audience, Tool: tool, Task: task})
	reason := ""
	switch {
	case err != nil:
		reason = "no upstream credential: " + err.Error()
	case cred.Header == "" || cred.Value == "":
		reason = "the upstream credential for " + cr.Audience + " needs request signing, which the guard does not do"
	case cred.Audience != "" && cred.Audience != cr.Audience:
		reason = "the broker returned a credential for another audience"
	}
	if reason != "" {
		out.Action, out.Status = domain.ActionBlock, http.StatusForbidden
		out.Reasons = append(out.Reasons, reason)
		out.Verdicts = append(out.Verdicts, domain.Verdict{RequestID: m.RequestID, Action: domain.ActionBlock, Reasons: []string{reason}})
		return
	}
	out.RemoveHeaders = append(out.RemoveHeaders, "authorization", "x-api-key", "api-key", "proxy-authorization")
	if out.SetHeaders == nil {
		out.SetHeaders = map[string]string{}
	}
	out.SetHeaders[strings.ToLower(cred.Header)] = cred.Value
}
