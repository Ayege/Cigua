package guard

import (
	"context"
	"net/http"
	"strings"

	"github.com/ayege/cigua/core/domain"
)

// Decisions on request headers, shared by the ext_proc server and the local
// guard. They run before a body arrives, because some requests never send
// one.

// HeaderList joins the lines of a repeated header into one field value, in
// order and without empty values. RFC 9110 §5.3 defines repeated lines of a
// list field as one value joined with commas, so the guard reads all of them
// as the upstream does, not just the first (B152).
func HeaderList(values []string) string {
	var kept []string
	for _, v := range values {
		if v = strings.TrimSpace(v); v != "" {
			kept = append(kept, v)
		}
	}
	return strings.Join(kept, ", ")
}

// RefuseTunnel refuses a request that asks to leave HTTP: CONNECT (with or
// without the :protocol pseudo-header of extended CONNECT, RFC 8441 and
// RFC 9220) or an Upgrade (WebSocket, h2c). After the switch the bytes are
// a tunnel the guard sees no messages of, so nothing on it would be
// inspected (B153). The method is compared without case: refusing a
// lower-case "connect" costs nothing.
func (e *Engine) RefuseTunnel(m Meta, upgrade, protocol string) (Outcome, bool) {
	var reason string
	switch {
	case strings.EqualFold(strings.TrimSpace(m.Method), http.MethodConnect):
		reason = "CONNECT tunnels are not inspected; refused"
	case strings.TrimSpace(protocol) != "":
		reason = "extended CONNECT (:protocol) is not inspected; refused"
	case strings.TrimSpace(upgrade) != "":
		reason = "protocol upgrades (Upgrade: " + domain.CapField(strings.TrimSpace(upgrade)) + ") are not inspected; refused"
	default:
		return Outcome{}, false
	}
	return e.refuse(m, FormatText, domain.DirectionPrompt, http.StatusForbidden, reason), true
}

// SignsBody reports a request the agent signed over its body: AWS
// Signature Version 4 or 4a, named by an Authorization line whose scheme
// starts with AWS4- or by X-Amz-Signature in the query. The payload hash is
// part of what is signed, so a body the guard changes fails the upstream's
// check unless the guard signs the request again (B49). Every line counts,
// and the query is read as queryPairs reads it.
func SignsBody(path string, authorization []string) bool {
	for _, a := range authorization {
		if scheme, _, _ := strings.Cut(strings.TrimSpace(a), " "); len(scheme) > 5 && strings.EqualFold(scheme[:5], "AWS4-") {
			return true
		}
	}
	for _, kv := range queryPairs(path) {
		if strings.EqualFold(strings.TrimSpace(kv.name), "x-amz-signature") {
			return true
		}
	}
	return false
}

// CredentialHeaders is the credential step at request headers on a route
// that injects the upstream credential (B167). It removes every header that
// can carry the agent's own credential, for every request, so no agent
// credential reaches the upstream even if no body phase follows. A request
// with no body (a GET, a stream open: Envoy sends no body message for it in
// BUFFERED mode) also gets its credential minted here, with the same checks
// as on a body (query credentials, audience binding, fail closed); one with
// a body is minted when the body is inspected, after its tool call is
// known. Other routes get a zero Outcome.
func (e *Engine) CredentialHeaders(ctx context.Context, m Meta, bodyless bool) Outcome {
	if _, ok := e.credentialRoute(m.Route); !ok {
		return Outcome{}
	}
	p := &parsed{format: DetectFormat(m.Path, nil)}
	out := Outcome{Format: p.format}
	if !bodyless {
		dropAgentCredentials(&out)
		return out
	}
	e.injectCredential(ctx, m, p, nil, &out)
	if out.Action == domain.ActionBlock {
		out.Status = http.StatusForbidden
	}
	return out
}
