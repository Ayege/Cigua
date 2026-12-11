package guard

import (
	"context"
	"iter"
	"net/http"
	"slices"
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

// bodyDigests are the headers that carry a digest or checksum of the body:
// Content-MD5 (RFC 1864), Digest (RFC 3230), Content-Digest and
// Repr-Digest (RFC 9530), x-goog-hash (Cloud Storage),
// x-ms-content-crc64 (Azure Storage), and the
// x-amz-sdk-checksum-algorithm that announces one of S3's
// x-amz-checksum-* headers (amzChecksum, matched by prefix).
var bodyDigests = []string{"content-md5", "digest", "content-digest", "repr-digest",
	"x-goog-hash", "x-ms-content-crc64", "x-amz-sdk-checksum-algorithm"}

const amzChecksum = "x-amz-checksum-"

// BodyDigests returns, in lower case and once each, the names among a
// message's header names that carry a digest or checksum of its body.
// They describe the sender's bytes: when the guard forwards another body (a
// redaction), Request removes the request's (Meta.BodyDigests), so the
// upstream neither refuses the redacted body nor checks it against the
// agent's (B362), and Response removes the reply's (Meta.ReplyDigests) from
// a reply redacted or replaced by a block (B552). Names are matched in any
// case without copying them: only a match is lowered.
func BodyDigests(names iter.Seq[string]) []string {
	var out []string
	for n := range names {
		digest := len(n) >= len(amzChecksum) && strings.EqualFold(n[:len(amzChecksum)], amzChecksum) ||
			slices.ContainsFunc(bodyDigests, func(d string) bool { return strings.EqualFold(n, d) })
		if !digest {
			continue
		}
		if n = strings.ToLower(n); !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	return out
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
	rt := e.Route(m.Route)
	if !e.injects(rt) {
		return Outcome{}
	}
	p := &parsed{format: DetectFormat(m.Path, nil)}
	out := Outcome{Format: p.format}
	if !bodyless {
		dropAgentCredentials(&out)
		return out
	}
	e.injectCredential(ctx, m, rt, p, nil, &out)
	if out.Action == domain.ActionBlock {
		out.Status = http.StatusForbidden
	}
	return out
}
