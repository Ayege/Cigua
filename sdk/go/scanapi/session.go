package scanapi

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
)

// Session claims (ADR-0044): a session id the agent cannot choose. The guard
// keeps information-flow state, plans, approvals and session-bound grants
// per (agent, session), so it counts a session id the client names only
// under the AgentPolicy's sessionSource: client. A framework hook (code
// outside the model's control) signs the session it runs instead, with a key
// the AgentPolicy names in spec.sessionKeys:
//
//	signer, err := scanapi.SessionSignerFromEnv(os.Getenv, 0) // CIGUA_SESSION_KEY, CIGUA_SESSION_KEY_ID
//	c, err := scanapi.New(api, scanapi.WithAPIKey(key),
//		scanapi.WithSession(scanapi.Session{Agent: spiffeID, ID: taskID, Signer: signer}))
//
// A claim is a compact JWS (RFC 7515) signed with HMAC-SHA256: header
// {"alg":"HS256","kid":KEY_ID,"typ":"cigua-session+jwt"}, payload
// {"exp","iat","sid","sub"}, where sub is the agent's SPIFFE id and sid the
// session. A sub-agent's claim also carries act ({"sub": PARENT_AGENT,
// "sid": PARENT_SESSION}, the RFC 8693 actor claim) and txn (the root
// session); a grandchild's nests the earlier actors inside act (B303), at
// most MaxSessionClaimActors in all. The JSON is compact with sorted keys and non-ASCII escaped, the
// bytes the Python and TypeScript SDKs sign, so the three SDKs produce the
// same claim (sdk/testdata/session-claims.json). Keep the key where the
// model cannot read it.

// Session claim headers and limits. The guard refuses what these refuse.
const (
	SessionClaimHeader  = "X-Cigua-Session-Claim"
	SessionHeader       = "X-Cigua-Session"        // the session the client names
	ParentSessionHeader = "X-Cigua-Parent-Session" // the client's own; a claim's act takes its place
	SessionClaimType    = "cigua-session+jwt"
	MinSessionKeyLen    = 32 // the hash output length (RFC 2104 §3)
	MaxSessionClaimTTL  = 24 * time.Hour
	DefaultSessionTTL   = 5 * time.Minute
	MaxSessionIDLen     = 1024 // bytes of UTF-8
	// MaxSessionClaimActors bounds a claim's act chain: the parent and
	// three earlier actors.
	MaxSessionClaimActors = 4
)

// SessionKeyNamePattern is the form of a session key id: a file name in the
// guard's -session-keys directory that is not a dot file, as the guard and
// the AgentPolicy CRD take it, with at most 253 characters.
const SessionKeyNamePattern = `^[A-Za-z0-9][-._A-Za-z0-9]*$`

var sessionKeyName = regexp.MustCompile(SessionKeyNamePattern)

// sessionKeySpace is the white space dropped around a key: ASCII only, as
// the guard drops it from a key file and the Python and TypeScript SDKs from
// their keys (B483). Other white space, such as U+00A0, is part of the key.
const sessionKeySpace = " \t\n\v\f\r"

// SessionSigner signs session claims with one key the guard shares. It is
// safe for concurrent use.
type SessionSigner struct {
	key   []byte
	keyID string
	ttl   time.Duration
	now   func() time.Time
}

// NewSessionSigner returns a signer for key (at least MinSessionKeyLen
// bytes; surrounding ASCII white space is dropped, as the guard drops it
// from a key file) named keyID (the key's file name in the guard's -session-keys
// directory and its name in the AgentPolicy's sessionKeys). Each claim is
// valid for ttl, whole seconds from 1s to MaxSessionClaimTTL; 0 means
// DefaultSessionTTL. A fresh claim is signed for every request.
func NewSessionSigner(key []byte, keyID string, ttl time.Duration) (*SessionSigner, error) {
	k := bytes.Trim(key, sessionKeySpace)
	if len(k) < MinSessionKeyLen {
		return nil, fmt.Errorf("scanapi: session key must be at least %d bytes, got %d", MinSessionKeyLen, len(k))
	}
	if len(keyID) > 253 || !sessionKeyName.MatchString(keyID) {
		return nil, fmt.Errorf("scanapi: session key id %q is not a key name (%s)", keyID, sessionKeyName)
	}
	if ttl == 0 {
		ttl = DefaultSessionTTL
	}
	if ttl < time.Second || ttl > MaxSessionClaimTTL {
		return nil, fmt.Errorf("scanapi: session claim ttl must be 1s to %s", MaxSessionClaimTTL)
	}
	return &SessionSigner{key: append([]byte(nil), k...), keyID: keyID, ttl: ttl.Truncate(time.Second), now: time.Now}, nil
}

// SessionSignerFromEnv returns a signer from CIGUA_SESSION_KEY and
// CIGUA_SESSION_KEY_ID, read with getenv (os.Getenv); nil and no error when
// neither is set.
func SessionSignerFromEnv(getenv func(string) string, ttl time.Duration) (*SessionSigner, error) {
	key, id := getenv("CIGUA_SESSION_KEY"), getenv("CIGUA_SESSION_KEY_ID")
	switch {
	case key == "" && id == "":
		return nil, nil
	case key == "" || id == "":
		return nil, errors.New("scanapi: set both CIGUA_SESSION_KEY and CIGUA_SESSION_KEY_ID, or neither")
	}
	return NewSessionSigner([]byte(key), id, ttl)
}

// ClaimParent names the task that started a sub-agent's session (B235)
// and the tasks before it (B303).
type ClaimParent struct {
	// Session is the parent's session: its flow state counts for this
	// session's tool calls. Empty: no parent.
	Session string
	// Agent is the parent's agent (default the agent itself; another
	// agent's AgentPolicy must name this key too).
	Agent string
	// Ancestors are the earlier tasks, the parent's parent first: their
	// flow state counts too, so a grandchild is held by what the root read
	// (at most MaxSessionClaimActors-1; they need Session).
	Ancestors []ClaimActor
	// Root is the session at the top of the chain (default the last
	// ancestor's session, else Session); decisions record it for search.
	Root string
}

// ClaimActor is an earlier task in a claim's act chain: an agent and the
// session it ran.
type ClaimActor struct {
	Agent, Session string
}

// Claim returns the claim that agent runs session, valid for the signer's
// ttl from now.
func (s *SessionSigner) Claim(agent, session string, parent ClaimParent) (string, error) {
	return s.ClaimAt(s.now(), agent, session, parent)
}

// ClaimAt is Claim issued at now.
func (s *SessionSigner) ClaimAt(now time.Time, agent, session string, parent ClaimParent) (string, error) {
	if agent == "" || !utf8.ValidString(agent) {
		return "", errors.New("scanapi: a session claim names the agent")
	}
	if err := checkSessionID("session id", session); err != nil {
		return "", err
	}
	if parent.Session == "" && (parent.Agent != "" || parent.Root != "" || len(parent.Ancestors) > 0) {
		return "", errors.New("scanapi: a parent agent, ancestors or root need a parent session")
	}
	var act, root string
	if parent.Session != "" {
		if len(parent.Ancestors) >= MaxSessionClaimActors {
			return "", fmt.Errorf("scanapi: at most %d ancestors: the guard refuses a longer act chain", MaxSessionClaimActors-1)
		}
		pa := parent.Agent
		if pa == "" {
			pa = agent
		}
		actors := append([]ClaimActor{{Agent: pa, Session: parent.Session}}, parent.Ancestors...)
		// The innermost act is the earliest actor; each one wraps the next.
		for i := len(actors) - 1; i >= 0; i-- {
			a, what := actors[i], "ancestor"
			if i == 0 {
				what = "parent"
			}
			if a.Agent == "" || !utf8.ValidString(a.Agent) {
				return "", fmt.Errorf("scanapi: the %s's agent is empty or not UTF-8", what)
			}
			if err := checkSessionID(what+" session id", a.Session); err != nil {
				return "", err
			}
			var w claimJSON // members in sorted order, as the other SDKs write them
			if act != "" {
				w.raw("act", act)
			}
			w.str("sid", a.Session)
			w.str("sub", a.Agent)
			act = w.String()
		}
		if root = parent.Root; root == "" {
			root = actors[len(actors)-1].Session // the earliest actor's
		}
		if err := checkSessionID("root session id", root); err != nil {
			return "", err
		}
	}
	iat := now.Unix()
	var p claimJSON // members in sorted order, as the other SDKs write them
	if act != "" {
		p.raw("act", act)
	}
	p.raw("exp", strconv.FormatInt(iat+int64(s.ttl/time.Second), 10))
	p.raw("iat", strconv.FormatInt(iat, 10))
	p.str("sid", session)
	p.str("sub", agent)
	if act != "" {
		p.str("txn", root)
	}
	var h claimJSON
	h.str("alg", "HS256")
	h.str("kid", s.keyID)
	h.str("typ", SessionClaimType)
	enc := base64.RawURLEncoding
	input := enc.EncodeToString([]byte(h.String())) + "." + enc.EncodeToString([]byte(p.String()))
	m := hmac.New(sha256.New, s.key)
	m.Write([]byte(input))
	return input + "." + enc.EncodeToString(m.Sum(nil)), nil
}

// checkSessionID refuses an id the guard refuses: 1 to MaxSessionIDLen
// bytes of UTF-8 without control characters.
func checkSessionID(what, id string) error {
	switch {
	case id == "" || len(id) > MaxSessionIDLen:
		return fmt.Errorf("scanapi: %s must be 1 to %d bytes, got %d", what, MaxSessionIDLen, len(id))
	case !utf8.ValidString(id):
		return fmt.Errorf("scanapi: %s is not valid UTF-8", what)
	case strings.IndexFunc(id, unicode.IsControl) >= 0:
		return fmt.Errorf("scanapi: %s contains a control character", what)
	}
	return nil
}

// claimJSON writes a compact JSON object member by member, in the order
// given. Strings are escaped as Python's json.dumps escapes them by default:
// every character outside printable ASCII as \uXXXX (a pair of them outside
// the BMP), so every SDK signs the same bytes.
type claimJSON struct {
	b strings.Builder
}

func (w *claimJSON) raw(name, value string) {
	if w.b.Len() == 0 {
		w.b.WriteByte('{')
	} else {
		w.b.WriteByte(',')
	}
	w.b.WriteString(quoteJSON(name))
	w.b.WriteByte(':')
	w.b.WriteString(value)
}

func (w *claimJSON) str(name, value string) { w.raw(name, quoteJSON(value)) }

func (w *claimJSON) String() string { return w.b.String() + "}" }

func quoteJSON(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch {
		case r == '"' || r == '\\':
			b.WriteByte('\\')
			b.WriteRune(r)
		case r == '\b':
			b.WriteString(`\b`)
		case r == '\f':
			b.WriteString(`\f`)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteString(`\t`)
		case r >= ' ' && r <= '~':
			b.WriteRune(r)
		case r > 0xFFFF:
			hi, lo := utf16.EncodeRune(r)
			fmt.Fprintf(&b, `\u%04x\u%04x`, hi, lo)
		default:
			fmt.Fprintf(&b, `\u%04x`, r)
		}
	}
	b.WriteByte('"')
	return b.String()
}

// Session binds every request of a client to an agent's session
// (WithSession), and gives the headers for the agent's requests through
// the gateway (Headers).
type Session struct {
	// Agent is the agent's SPIFFE id; a claim names it.
	Agent string
	// ID is the task or session id.
	ID string
	// ParentSession and ParentAgent name the task that started this one
	// (a sub-agent). With Signer the claim carries them; without one they
	// count only under the AgentPolicy's sessionSource: client.
	ParentSession, ParentAgent string
	// Ancestors are the earlier tasks, the parent's parent first (B303).
	// Only a claim carries them: they need Signer and ParentSession.
	Ancestors []ClaimActor
	// Signer signs a fresh claim for every request. Nil: the session
	// counts only under the AgentPolicy's sessionSource: client.
	Signer *SessionSigner
}

// Headers returns the headers that bind a request to the session: the
// session id, and a claim signed now (with Signer) or the parent session
// (without one). An empty ID gives no headers.
func (s Session) Headers() (http.Header, error) {
	h := http.Header{}
	if s.ID == "" {
		return h, nil
	}
	h.Set(SessionHeader, s.ID)
	switch {
	case s.Signer != nil:
		c, err := s.Signer.Claim(s.Agent, s.ID, ClaimParent{Session: s.ParentSession, Agent: s.ParentAgent, Ancestors: s.Ancestors})
		if err != nil {
			return nil, err
		}
		h.Set(SessionClaimHeader, c)
	case s.ParentSession != "":
		h.Set(ParentSessionHeader, s.ParentSession)
	}
	return h, nil
}
