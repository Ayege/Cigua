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

// Session identity (ADR-0044, B158). Flow state, plans, approvals and
// session-bound grants are kept per (agent, session id). A session id the
// agent picks lets a hijacked agent start a clean session, so the id comes
// from a source the agent does not control, in this order:
//
//  1. a session claim the framework hook signed (Claim), verified with a
//     key the agent's AgentPolicy names (sessionKeys);
//  2. the gateway (Gateway): a JWT sid claim the gateway verified and
//     forwarded in a header the guard is configured to read;
//  3. the Scan API key's task binding (Task).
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
// the agent (sub), the session (sid) and an expiry (exp).

// SessionSources are the session ids one request offers, by source.
// Inbound adapters fill them; SessionIdentity.Resolve decides which counts.
type SessionSources struct {
	// Claim is a session claim the framework hook signed
	// (X-Cigua-Session-Claim).
	Claim string
	// Gateway is the session the gateway asserted in its configured header
	// (a JWT sid it verified). Only the gateway path sets it.
	Gateway string
	// Task is the Scan API key's task binding.
	Task string
	// Client is the session id the client chose itself.
	Client string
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
	// MinSessionKeyLen is the shortest session key accepted: the length of
	// the hash output (RFC 2104 §3).
	MinSessionKeyLen = 32
)

// Resolve returns the session id of a request from agent under pol, and
// where it came from. A claim is verified only when pol names session
// keys; a claim they cannot verify is an ErrSessionClaim error. An empty id
// comes with origin domain.SessionUnsigned when pol names session keys and
// no source gave a session, and domain.SessionClientIgnored when the client
// named one the policy does not accept. A nil SessionIdentity has no keys.
func (s *SessionIdentity) Resolve(pol domain.AgentPolicy, agent string, in SessionSources) (string, domain.SessionOrigin, error) {
	if in.Claim != "" && len(pol.SessionKeys) > 0 {
		sid, err := s.verifyClaim(pol, agent, in.Claim)
		if err != nil {
			return "", "", err
		}
		return sid, domain.SessionFromClaim, nil
	}
	for _, c := range []struct {
		id     string
		origin domain.SessionOrigin
	}{{in.Gateway, domain.SessionFromGateway}, {in.Task, domain.SessionFromKey}} {
		if c.id != "" {
			if err := ValidSessionID(c.id); err != nil {
				return "", "", fmt.Errorf("%w (%s): %v", ErrSessionID, c.origin, err)
			}
			return c.id, c.origin, nil
		}
	}
	if in.Client == "" || pol.SessionSource != domain.SessionSourceClient {
		switch {
		case len(pol.SessionKeys) > 0:
			return "", domain.SessionUnsigned, nil
		case in.Client != "":
			return "", domain.SessionClientIgnored, nil
		}
		return "", "", nil
	}
	if err := ValidSessionID(in.Client); err != nil {
		return "", "", fmt.Errorf("%w (client): %v", ErrSessionID, err)
	}
	return in.Client, domain.SessionFromClient, nil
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
}

func claimError(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrSessionClaim, fmt.Sprintf(format, a...))
}

// verifyClaim checks a session claim and returns its session id. The
// header is read first only to find the key; nothing in the payload is
// read before the signature is verified.
func (s *SessionIdentity) verifyClaim(pol domain.AgentPolicy, agent, token string) (string, error) {
	if len(token) > maxClaimLen {
		return "", claimError("too long (%d bytes, at most %d)", len(token), maxClaimLen)
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return "", claimError("malformed: not a compact JWS")
	}
	enc := base64.RawURLEncoding.Strict()
	var hdr claimHeader
	if err := decodeClaimPart(enc, parts[0], &hdr); err != nil {
		return "", err
	}
	if hdr.Alg != "HS256" {
		return "", claimError("alg %q: only HS256 is accepted", hdr.Alg)
	}
	if hdr.Typ != SessionClaimType {
		return "", claimError("typ %q: want %s", hdr.Typ, SessionClaimType)
	}
	if !slices.Contains(pol.SessionKeys, hdr.Kid) {
		return "", claimError("key %q is not one of the AgentPolicy's sessionKeys", hdr.Kid)
	}
	var key []byte
	if s != nil {
		key = s.Keys[hdr.Kid]
	}
	if len(key) == 0 {
		return "", claimError("session key %q is not loaded by this guard (-session-keys)", hdr.Kid)
	}
	sig, err := enc.DecodeString(parts[2])
	if err != nil {
		return "", claimError("malformed signature")
	}
	m := hmac.New(sha256.New, key)
	m.Write([]byte(parts[0] + "." + parts[1]))
	if !hmac.Equal(sig, m.Sum(nil)) {
		return "", claimError("signature does not verify with key %q", hdr.Kid)
	}
	var p claimPayload
	if err := decodeClaimPart(enc, parts[1], &p); err != nil {
		return "", err
	}
	if p.Sub != agent {
		return "", claimError("the claim is for another agent")
	}
	if err := ValidSessionID(p.Sid); err != nil {
		return "", claimError("session id: %v", err)
	}
	if p.Exp == nil {
		return "", claimError("no exp")
	}
	now, exp := s.Clock.Now(), time.Unix(*p.Exp, 0)
	if !now.Before(exp.Add(claimLeeway)) {
		return "", claimError("expired at %s", exp.UTC().Format(time.RFC3339))
	}
	if exp.After(now.Add(positive(s.MaxClaimTTL, 24*time.Hour) + claimLeeway)) {
		return "", claimError("exp %s is too far ahead", exp.UTC().Format(time.RFC3339))
	}
	return p.Sid, nil
}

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
