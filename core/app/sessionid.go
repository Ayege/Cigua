package app

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

// Session identity (ADR-0044). Flow state, plans, approvals and
// session-bound grants are kept per (agent, session id). A session id the
// agent picks lets a hijacked agent start a clean session, so the id comes
// from a source the agent does not control, in this order:
//
//  1. a session claim the framework hook signed (Claim), verified with a
//     key the agent's AgentPolicy names (sessionKeys);
//  2. the gateway (Gateway): a JWT sid claim the gateway verified and
//     forwarded in a header the guard is configured to read;
//  3. the gateway's downstream connection (Connection), where the guard
//     is set to take it and the policy expects no signed claim;
//  4. the Scan API key's task binding (Task).
//
// The client's own id (Client: X-Cigua-Session, a session field or
// attribute) counts only when the policy sets sessionSource: client. The
// origin is returned so decisions record which source was used.
//
// A session claim is a compact JWS (RFC 7515) with HMAC-SHA256: both sides
// have it in their standard library (Go crypto/hmac, Python hmac), so the
// SDK needs no new dependency. Its header is
// {"alg":"HS256","kid":KEY,"typ":"cigua-session+jwt"}: the alg is checked
// exactly and the type is explicit (RFC 8725 §3.1, §3.11). Its payload names
// the agent (sub), the session (sid) and an expiry (exp). A sub-agent's
// claim also names its parent: act, the RFC 8693 (§4.1) actor
// claim, holds the parent's agent (sub) and session (sid), and txn, the
// transaction id of OAuth Transaction Tokens, the root session. A nested
// act names an earlier actor (the parent's parent, and so on). RFC 8693
// calls earlier actors informational for access control; for flow control
// they count: untrusted content the root read must hold a
// grandchild's call as it holds the child's. Each actor is checked as the
// parent is, and a chain of more than maxClaimActors is refused, so no
// actor is silently left out. txn is recorded, not read: it names no
// agent, and flow state is kept per (agent, session).
//
// A parent the client names (X-Cigua-Parent-Session, parent_session)
// counts under sessionSource client; in a gateway, connection or key session, only if
// the caller's identity was already recorded in it (domain.ParentIfSeen,
// decided by the flow tracker); otherwise it is ignored and the origin says
// why.

// SessionSources are the session ids one request offers, by source.
// Inbound adapters fill them; SessionIdentity.Resolve decides which counts.
type SessionSources struct {
	// Claim is a session claim the framework hook signed
	// (X-Cigua-Session-Claim).
	Claim string
	// Gateway is the session the gateway asserted in its configured header
	// (a JWT sid it verified). Only the gateway path sets it.
	Gateway string
	// Connection is the id of the downstream connection the gateway
	// reported. Only the gateway path sets it, when configured to.
	Connection string
	// Task is the Scan API key's task binding.
	Task string
	// Client is the session id the client chose itself.
	Client string
	// ParentClient is the parent session the client named
	// (X-Cigua-Parent-Session, parent_session), and ParentAgentClient its
	// agent (parent_agent on the Scan API; empty for the caller itself).
	ParentClient, ParentAgentClient string
}

// Session is a request's resolved session.
type Session struct {
	ID     string
	Origin domain.SessionOrigin
	// Lineage is the parent session whose flow state counts (set only when
	// it counts, or may count: domain.ParentIfSeen), with a signed claim's
	// earlier actors and root; ParentSource says where the parent came
	// from, or why a parent the client named was ignored. Empty when no
	// parent was named.
	domain.Lineage
}

// SessionIdentity resolves a request's session id.
type SessionIdentity struct {
	// Keys are the guard's session keys by name (HMAC-SHA256 secrets of at
	// least 32 bytes). An AgentPolicy names those its agents' claims may be
	// signed with.
	Keys  map[string][]byte
	Clock ports.Clock
	// MaxClaimTTL bounds how far ahead of now a claim may expire (default
	// 24h), so a leaked claim is not usable for long.
	MaxClaimTTL time.Duration
}

// Session errors. ErrSessionClaim: a claim the policy's keys cannot verify
// (refused, never read as no claim). ErrSessionID: a session id that is
// empty where one is required, longer than domain.MaxSessionIDLen, or not
// printable UTF-8.
var (
	ErrSessionClaim = errors.New("session claim refused")
	ErrSessionID    = errors.New("invalid session id")
)

// Claim limits.
const (
	// SessionClaimType is the claim's JOSE typ.
	SessionClaimType = "cigua-session+jwt"
	maxClaimLen      = 4096
	claimLeeway      = time.Minute // clock skew allowed past exp
	// maxClaimActors bounds a claim's act chain: the parent and three
	// earlier actors. Each one is a flow-state lookup on every tool call.
	maxClaimActors = 4
	// MinSessionKeyLen is the shortest session key accepted: the length of
	// the hash output (RFC 2104 §3).
	MinSessionKeyLen = 32
)

// Resolve returns the session of a request from agent under pol: its id,
// where it came from, and the parent session that counts for its tool
// calls. A claim is verified only when pol names session keys; a claim they
// cannot verify is an ErrSessionClaim error. An empty id comes with origin
// domain.SessionUnsigned when pol names session keys and no source gave a
// session, and domain.SessionClientIgnored when the client named one the
// policy does not accept. policyOf returns another identity's AgentPolicy:
// a claim whose parent is another agent is accepted only when that agent's
// policy names the claim's key too (nil: never). A nil SessionIdentity has
// no keys.
func (s *SessionIdentity) Resolve(pol domain.AgentPolicy, agent string, in SessionSources, policyOf func(string) (domain.AgentPolicy, bool)) (Session, error) {
	if in.Claim != "" && len(pol.SessionKeys) > 0 {
		c, err := s.verifyClaim(pol, agent, in.Claim, policyOf)
		if err != nil {
			return Session{}, err
		}
		out := Session{ID: c.Sid, Origin: domain.SessionFromClaim}
		if c.Txn != nil {
			out.Root = *c.Txn
		}
		if c.Act != nil {
			out.ParentAgent, out.ParentSession, out.ParentSource = c.Act.Sub, c.Act.Sid, domain.SessionFromClaim
			for a := c.Act.Act; a != nil; a = a.Act {
				out.Ancestors = append(out.Ancestors, domain.ProvenanceKey{Agent: a.Sub, Session: a.Sid})
			}
			return out, nil
		}
		return clientParent(out, pol, agent, in)
	}
	connection := in.Connection
	if len(pol.SessionKeys) > 0 {
		// A dropped claim stays unsigned: the agent starts a new
		// connection when it likes.
		connection = ""
	}
	for _, c := range []struct {
		id     string
		origin domain.SessionOrigin
	}{{in.Gateway, domain.SessionFromGateway}, {connection, domain.SessionFromConnection}, {in.Task, domain.SessionFromKey}} {
		if c.id != "" {
			if err := ValidSessionID(c.id); err != nil {
				return Session{}, fmt.Errorf("%w (%s): %v", ErrSessionID, c.origin, err)
			}
			return clientParent(Session{ID: c.id, Origin: c.origin}, pol, agent, in)
		}
	}
	var out Session
	switch {
	case in.Client != "" && pol.SessionSource == domain.SessionSourceClient:
		if err := ValidSessionID(in.Client); err != nil {
			return Session{}, fmt.Errorf("%w (client): %v", ErrSessionID, err)
		}
		out = Session{ID: in.Client, Origin: domain.SessionFromClient}
	case len(pol.SessionKeys) > 0:
		out.Origin = domain.SessionUnsigned
	case in.Client != "":
		out.Origin = domain.SessionClientIgnored
	}
	return clientParent(out, pol, agent, in)
}

// clientParent applies the rule for a parent the client named to a
// session resolved from any source but a claim's act. It counts under
// sessionSource client. In a gateway, connection or key session it may count, for the
// caller's own identity only, if that identity was recorded in it
// (domain.ParentIfSeen); another identity's parent was never seen by the
// caller. Otherwise it is ignored: unsigned when the policy names session
// keys, client_ignored when it does not. A parent that is used must be a
// valid session id; an ignored one is not checked.
func clientParent(out Session, pol domain.AgentPolicy, agent string, in SessionSources) (Session, error) {
	if in.ParentClient == "" {
		return out, nil
	}
	parentAgent := in.ParentAgentClient
	if parentAgent == "" {
		parentAgent = agent
	}
	origin := domain.SessionClientIgnored
	switch {
	case pol.SessionSource == domain.SessionSourceClient:
		origin = domain.SessionFromClient
	case out.Origin == domain.SessionFromGateway || out.Origin == domain.SessionFromConnection || out.Origin == domain.SessionFromKey:
		if parentAgent != agent {
			out.ParentSource = domain.ParentUnseen
			return out, nil
		}
		origin = domain.ParentIfSeen
	case len(pol.SessionKeys) > 0:
		origin = domain.SessionUnsigned
	}
	out.ParentSource = origin
	if origin != domain.SessionFromClient && origin != domain.ParentIfSeen {
		return out, nil
	}
	if err := ValidSessionID(in.ParentClient); err != nil {
		return Session{}, fmt.Errorf("%w (parent): %v", ErrSessionID, err)
	}
	out.ParentAgent, out.ParentSession = parentAgent, in.ParentClient
	return out, nil
}

// claimHeader and claimPayload are the parts of a session claim the guard
// reads; other members are ignored.
type claimHeader struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
	Kid string `json:"kid"`
}

type claimPayload struct {
	Sub string `json:"sub"`
	Sid string `json:"sid"`
	Exp *int64 `json:"exp"`
	// Txn is the root session (Transaction Tokens' txn); Act the parent
	// (RFC 8693 act), whose own act is the earlier actor. Both are
	// optional.
	Txn *string     `json:"txn"`
	Act *claimActor `json:"act"`
}

// claimActor is one act: an actor's agent and session, and the actor
// before it (a nested act).
type claimActor struct {
	Sub string      `json:"sub"`
	Sid string      `json:"sid"`
	Act *claimActor `json:"act"`
}

func claimError(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrSessionClaim, fmt.Sprintf(format, a...))
}

// verifyClaim checks a session claim and returns its payload. The header is
// read first only to find the key; nothing in the payload is read before
// the signature is verified.
func (s *SessionIdentity) verifyClaim(pol domain.AgentPolicy, agent, token string, policyOf func(string) (domain.AgentPolicy, bool)) (claimPayload, error) {
	var p claimPayload
	if len(token) > maxClaimLen {
		return p, claimError("too long (%d bytes, at most %d)", len(token), maxClaimLen)
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return p, claimError("malformed: not a compact JWS")
	}
	enc := base64.RawURLEncoding.Strict()
	var hdr claimHeader
	if err := decodeClaimPart(enc, parts[0], &hdr); err != nil {
		return p, err
	}
	if hdr.Alg != "HS256" {
		return p, claimError("alg %q: only HS256 is accepted", hdr.Alg)
	}
	if hdr.Typ != SessionClaimType {
		return p, claimError("typ %q: want %s", hdr.Typ, SessionClaimType)
	}
	if !slices.Contains(pol.SessionKeys, hdr.Kid) {
		return p, claimError("key %q is not one of the AgentPolicy's sessionKeys", hdr.Kid)
	}
	var key []byte
	if s != nil {
		key = s.Keys[hdr.Kid]
	}
	if len(key) == 0 {
		return p, claimError("session key %q is not loaded by this guard (-session-keys)", hdr.Kid)
	}
	sig, err := enc.DecodeString(parts[2])
	if err != nil {
		return p, claimError("malformed signature")
	}
	m := hmac.New(sha256.New, key)
	m.Write([]byte(parts[0] + "." + parts[1]))
	if !hmac.Equal(sig, m.Sum(nil)) {
		return p, claimError("signature does not verify with key %q", hdr.Kid)
	}
	if err := decodeClaimPart(enc, parts[1], &p); err != nil {
		return claimPayload{}, err
	}
	if p.Sub != agent {
		return claimPayload{}, claimError("the claim is for another agent")
	}
	if err := ValidSessionID(p.Sid); err != nil {
		return claimPayload{}, claimError("session id: %v", err)
	}
	if p.Exp == nil {
		return claimPayload{}, claimError("no exp")
	}
	now, exp := s.Clock.Now(), time.Unix(*p.Exp, 0)
	if !now.Before(exp.Add(claimLeeway)) {
		return claimPayload{}, claimError("expired at %s", exp.UTC().Format(time.RFC3339))
	}
	if exp.After(now.Add(positive(s.MaxClaimTTL, 24*time.Hour) + claimLeeway)) {
		return claimPayload{}, claimError("exp %s is too far ahead", exp.UTC().Format(time.RFC3339))
	}
	if p.Txn != nil {
		if err := ValidSessionID(*p.Txn); err != nil {
			return claimPayload{}, claimError("txn: %v", err)
		}
	}
	n := 0
	for a := p.Act; a != nil; a = a.Act {
		if n++; n > maxClaimActors {
			return claimPayload{}, claimError("act chain longer than %d actors", maxClaimActors)
		}
		if err := checkClaimActor(*a, n, agent, hdr.Kid, policyOf); err != nil {
			return claimPayload{}, err
		}
	}
	return p, nil
}

// checkClaimActor checks the act at pos in a claim's chain (1 is the
// parent, 2 the actor before it, and so on): an agent and a valid session.
// It may be another agent only when that agent's AgentPolicy names the
// claim's key too, so the owners of both agents trust the hook that signed
// it. An error names the act by its path in the claim (act, act.act, ...),
// so a refused earlier actor does not read as the parent.
func checkClaimActor(act claimActor, pos int, agent, kid string, policyOf func(string) (domain.AgentPolicy, bool)) error {
	if act.Sub == "" {
		return claimError("%s names no agent (sub)", actPath(pos))
	}
	if err := ValidSessionID(act.Sid); err != nil {
		return claimError("%s session id: %v", actPath(pos), err)
	}
	if act.Sub == agent {
		return nil
	}
	if policyOf != nil {
		if pp, ok := policyOf(act.Sub); ok && slices.Contains(pp.SessionKeys, kid) {
			return nil
		}
	}
	return claimError("%s: the AgentPolicy of %s does not name key %q", actPath(pos), act.Sub, kid)
}

// actPath is the path of the act at pos in a claim: act, act.act, ... It is
// built for an error only, so an accepted claim costs no allocation.
func actPath(pos int) string { return strings.TrimSuffix(strings.Repeat("act.", pos), ".") }

func decodeClaimPart(enc *base64.Encoding, part string, v any) error {
	b, err := enc.DecodeString(part)
	if err != nil {
		return claimError("malformed: %v", err)
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	if err := dec.Decode(v); err != nil || dec.More() {
		return claimError("malformed JSON")
	}
	return nil
}

// ValidSessionID checks a session id: 1 to domain.MaxSessionIDLen bytes of
// UTF-8 without control characters. Session ids are parts of store keys and
// approval hashes, joined with NUL bytes.
func ValidSessionID(id string) error {
	switch {
	case id == "":
		return errors.New("empty")
	case len(id) > domain.MaxSessionIDLen:
		return fmt.Errorf("%d bytes, at most %d", len(id), domain.MaxSessionIDLen)
	case !utf8.ValidString(id):
		return errors.New("not UTF-8")
	case strings.IndexFunc(id, unicode.IsControl) >= 0:
		return errors.New("contains a control character")
	}
	return nil
}
