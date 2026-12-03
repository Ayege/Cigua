package guard

import (
	"context"
	"net/http"
	"strings"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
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
// body is the request body as inspected (decoded); a signed request is
// forwarded with exactly these bytes.
func (e *Engine) injectCredential(ctx context.Context, m Meta, p *parsed, body []byte, out *Outcome) {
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
	case cred.Audience != "" && cred.Audience != cr.Audience:
		reason = "the broker returned a credential for another audience"
	case cred.Header == "" || cred.Value == "":
		// Structured credentials (AWS) sign the request instead.
		reason = e.signAWS(m, cr.Audience, cred, body, out)
	}
	if reason != "" {
		out.Action, out.Status = domain.ActionBlock, http.StatusForbidden
		out.Reasons = append(out.Reasons, reason)
		out.Verdicts = append(out.Verdicts, domain.Verdict{RequestID: m.RequestID, Action: domain.ActionBlock, Reasons: []string{reason}})
		return
	}
	if cred.Header != "" {
		dropAgentCredentials(out)
		out.SetHeaders[strings.ToLower(cred.Header)] = cred.Value
	}
	keepSetHeaders(out)
}

// keepSetHeaders drops removals of headers that are also set: a header must
// not appear in both lists of one mutation, whose order Envoy does not fix.
func keepSetHeaders(out *Outcome) {
	kept := out.RemoveHeaders[:0]
	for _, h := range out.RemoveHeaders {
		if _, set := out.SetHeaders[h]; !set {
			kept = append(kept, h)
		}
	}
	out.RemoveHeaders = kept
}

// dropAgentCredentials removes whatever credential the agent sent.
func dropAgentCredentials(out *Outcome) {
	out.RemoveHeaders = append(out.RemoveHeaders, "authorization", "x-api-key", "api-key", "x-goog-api-key", "proxy-authorization",
		"x-amz-security-token", "x-amz-date", "x-amz-content-sha256")
	if out.SetHeaders == nil {
		out.SetHeaders = map[string]string{}
	}
}
