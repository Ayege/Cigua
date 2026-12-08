package guard

import (
	"context"
	"log/slog"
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
	// The agent's headers are replaced below, but a credential in the query
	// string would still reach the upstream beside the minted one (Gemini's
	// ?key=, a presigned AWS URL). On a credential route the agent holds no
	// credential, so such a request is refused before anything is minted.
	if name, found := queryCredential(m.Path); found {
		reason := "the request carries a credential in the query string (" + name + "); this route injects the upstream credential"
		if name == "" {
			reason = "the request's query string cannot be read; this route injects the upstream credential"
		}
		out.Action, out.Status = domain.ActionBlock, http.StatusForbidden
		out.Reasons = append(out.Reasons, reason)
		out.Verdicts = append(out.Verdicts, domain.Verdict{RequestID: m.RequestID, Action: domain.ActionBlock, Reasons: []string{reason}})
		return
	}
	if m.Agent == "" {
		// No identity: a peer that is not the authenticated gateway, or a
		// request the gateway did not identify. The broker would refuse it;
		// the guard does not ask (T189, ADR-0042).
		out.Action, out.Status = domain.ActionBlock, http.StatusForbidden
		out.Reasons = append(out.Reasons, noIdentityReason)
		out.Verdicts = append(out.Verdicts, domain.Verdict{RequestID: m.RequestID, Action: domain.ActionBlock, Reasons: []string{noIdentityReason}})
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
		// The broker's error can name sources, grants and token endpoints:
		// it goes to the guard log, and the agent gets a fixed reason (B168).
		reason = mintFailedReason
		slog.Warn("upstream credential mint failed", "route", domain.CapField(m.Route), "agent", domain.CapField(m.Agent),
			"audience", cr.Audience, "request_id", domain.CapField(m.RequestID), "err", err)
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

// mintFailedReason is all an agent learns about a failed mint.
const mintFailedReason = "no upstream credential for this route"

// noIdentityReason refuses a credential route to a request with no identity.
const noIdentityReason = "the request has no authenticated identity; this route injects the upstream credential"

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

// agentCredentialHeaders carry a credential on the APIs the guard knows: bearer
// tokens, provider API keys (OpenAI, Anthropic, Azure OpenAI, Gemini), Azure
// API Management subscription keys, cookies and AWS signing headers. On a
// credential route none of them reaches the upstream beside the minted one,
// so an agent cannot use its own key (or an attacker's) on an allowlisted API.
var agentCredentialHeaders = []string{
	"authorization", "proxy-authorization", "x-api-key", "api-key", "x-goog-api-key",
	"ocp-apim-subscription-key", "cookie",
	"x-amz-security-token", "x-amz-date", "x-amz-content-sha256",
}

// dropAgentCredentials removes whatever credential the agent sent.
func dropAgentCredentials(out *Outcome) {
	out.RemoveHeaders = append(out.RemoveHeaders, agentCredentialHeaders...)
	if out.SetHeaders == nil {
		out.SetHeaders = map[string]string{}
	}
}

// queryCredentials are the query parameters that carry a credential on the
// provider APIs the guard knows (lower case): API keys, bearer tokens and the
// parts of a presigned AWS, Azure or Google URL. Each header in
// agentCredentialHeaders that an API also reads from the query is here
// under that name: Google APIs read `oauth_token` beside `access_token`
// (Gemini's discovery document, read 2026-12-08), Azure API Management
// reads `subscription-key` (B48).
var queryCredentials = map[string]bool{
	"key": true, "api_key": true, "apikey": true, "api-key": true, "x-api-key": true, "x-goog-api-key": true,
	"subscription-key": true, "access_token": true, "oauth_token": true, "token": true, "id_token": true, "authorization": true,
	"x-amz-signature": true, "x-amz-credential": true, "x-amz-security-token": true,
	"x-goog-signature": true, "x-goog-credential": true, "sig": true, "signature": true,
}

// queryCredential reports the first credential parameter in the query string
// of path, by name only (never its value). A query string that does not
// parse is reported with an empty name: what the upstream would read from it
// is unknown, so it is not forwarded with an injected credential. Names are
// compared after percent-decoding and without case, and both "&" and ";"
// separate parameters, since upstreams differ on ";".
func queryCredential(path string) (name string, found bool) {
	_, raw, ok := strings.Cut(path, "?")
	if !ok || raw == "" {
		return "", false
	}
	raw, _, _ = strings.Cut(raw, "#")
	for _, kv := range formPairs(raw) {
		if kv.badName {
			return "", true
		}
		if k := strings.ToLower(strings.TrimSpace(kv.name)); queryCredentials[k] {
			return k, true
		}
	}
	return "", false
}
