package app

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports/fakes"
)

// The claim vector was built with openssl (base64url header and payload,
// HMAC-SHA256 over "header.payload" with vectorKey), independently of this
// code:
//
//	header  {"alg":"HS256","kid":"k1","typ":"cigua-session+jwt"}
//	payload {"exp":1796731500,"iat":1796731200,"sid":"task-42","sub":"spiffe://acme.dev/ns/support/sa/bot"}
//
// The Python SDK's signer test asserts that it produces the same string.
const (
	vectorKey   = "0123456789abcdef0123456789abcdef"
	vectorAgent = "spiffe://acme.dev/ns/support/sa/bot"
	vectorClaim = "eyJhbGciOiJIUzI1NiIsImtpZCI6ImsxIiwidHlwIjoiY2lndWEtc2Vzc2lvbitqd3QifQ." +
		"eyJleHAiOjE3OTY3MzE1MDAsImlhdCI6MTc5NjczMTIwMCwic2lkIjoidGFzay00MiIsInN1YiI6InNwaWZmZTovL2FjbWUuZGV2L25zL3N1cHBvcnQvc2EvYm90In0." +
		"veFXwS4glJ31W-2l9ZYb1INgvsyFZoNx9o89ZTXvmig"
)

// vectorIat is the vector's iat: 2026-12-08T12:00:00Z; it expires 5 minutes later.
var vectorIat = time.Unix(1796731200, 0).UTC()

// signTestClaim builds a compact JWS from raw header and payload JSON.
func signTestClaim(key, header, payload string) string {
	enc := base64.RawURLEncoding
	in := enc.EncodeToString([]byte(header)) + "." + enc.EncodeToString([]byte(payload))
	m := hmac.New(sha256.New, []byte(key))
	m.Write([]byte(in))
	return in + "." + enc.EncodeToString(m.Sum(nil))
}

const testHeader = `{"alg":"HS256","kid":"k1","typ":"cigua-session+jwt"}`

func testPayload(exp int64, sid, sub string) string {
	return `{"exp":` + strconv.FormatInt(exp, 10) + `,"sid":"` + sid + `","sub":"` + sub + `"}`
}

// TestSessionIdentity (B158, ADR-0044 decision 1): the session id comes from
// a source the agent does not control, in order: a claim signed with a key
// the AgentPolicy names, the gateway, the Scan API key's task binding. The
// client's own id counts only under sessionSource client, and the origin is
// recorded either way.
func TestSessionIdentity(t *testing.T) {
	ids := &SessionIdentity{Keys: map[string][]byte{"k1": []byte(vectorKey), "k2": []byte("a-second-key-of-at-least-32-bytes")},
		Clock: fakes.Clock{T: vectorIat}}
	signed := domain.AgentPolicy{SessionKeys: []string{"k1"}}
	client := domain.AgentPolicy{SessionSource: domain.SessionSourceClient}
	all := SessionSources{Claim: vectorClaim, Gateway: "gw-1", Task: "task-key", Client: "chosen"}
	tests := []struct {
		name   string
		pol    domain.AgentPolicy
		in     SessionSources
		want   string
		origin domain.SessionOrigin
	}{
		{"a signed claim wins over every other source", signed, all, "task-42", domain.SessionFromClaim},
		{"then the gateway", client, SessionSources{Gateway: "gw-1", Task: "task-key", Client: "chosen"}, "gw-1", domain.SessionFromGateway},
		{"then the key's task binding", client, SessionSources{Task: "task-key", Client: "chosen"}, "task-key", domain.SessionFromKey},
		{"a client id is ignored by default", domain.AgentPolicy{}, SessionSources{Client: "chosen"}, "", domain.SessionClientIgnored},
		{"and under sessionSource verified", domain.AgentPolicy{SessionSource: domain.SessionSourceVerified}, SessionSources{Client: "chosen"}, "", domain.SessionClientIgnored},
		{"a client id counts under sessionSource client", client, SessionSources{Client: "chosen"}, "chosen", domain.SessionFromClient},
		{"no source", domain.AgentPolicy{}, SessionSources{}, "", ""},
		// A policy that names session keys expects signed sessions: a request
		// without a claim has none, and says so whatever the client named.
		{"no claim under a policy with keys", signed, SessionSources{}, "", domain.SessionUnsigned},
		{"no claim under a policy with keys, with a client id", signed, SessionSources{Client: "chosen"}, "", domain.SessionUnsigned},
		{"keys and sessionSource client: the client id counts without a claim",
			domain.AgentPolicy{SessionKeys: []string{"k1"}, SessionSource: domain.SessionSourceClient}, SessionSources{Client: "chosen"}, "chosen", domain.SessionFromClient},
		{"keys: the gateway still counts without a claim", signed, SessionSources{Gateway: "gw-1"}, "gw-1", domain.SessionFromGateway},
		{"a claim no policy key can verify is not used", client, SessionSources{Claim: vectorClaim, Client: "chosen"}, "chosen", domain.SessionFromClient},
	}
	for _, tt := range tests {
		got, origin, err := ids.Resolve(tt.pol, vectorAgent, tt.in)
		if err != nil || got != tt.want || origin != tt.origin {
			t.Errorf("%s: got %q %q %v, want %q %q", tt.name, got, origin, err, tt.want, tt.origin)
		}
	}
}

// TestSessionClaimRefused: a claim the policy's keys cannot verify is
// refused (fail closed), never read as no claim.
func TestSessionClaimRefused(t *testing.T) {
	ids := &SessionIdentity{Keys: map[string][]byte{"k1": []byte(vectorKey), "k2": []byte("a-second-key-of-at-least-32-bytes")},
		Clock: fakes.Clock{T: vectorIat}}
	signed := domain.AgentPolicy{SessionKeys: []string{"k1"}}
	exp := vectorIat.Add(5 * time.Minute).Unix()
	parts := strings.Split(vectorClaim, ".")
	tests := []struct {
		name  string
		pol   domain.AgentPolicy
		agent string
		claim string
		want  string
	}{
		{"another agent's claim", signed, "spiffe://acme.dev/ns/support/sa/other", vectorClaim, "another agent"},
		{"a key the policy does not name", domain.AgentPolicy{SessionKeys: []string{"k2"}}, vectorAgent, vectorClaim, "not one of the AgentPolicy's sessionKeys"},
		{"a tampered payload", signed, vectorAgent, parts[0] + "." + base64.RawURLEncoding.EncodeToString([]byte(testPayload(exp, "task-43", vectorAgent))) + "." + parts[2], "signature"},
		{"a bad signature", signed, vectorAgent, parts[0] + "." + parts[1] + ".AAAA", "signature"},
		{"alg none", signed, vectorAgent, base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","kid":"k1","typ":"cigua-session+jwt"}`)) + "." + parts[1] + ".", "alg"},
		{"another alg", signed, vectorAgent, signTestClaim(vectorKey, `{"alg":"HS512","kid":"k1","typ":"cigua-session+jwt"}`, testPayload(exp, "s", vectorAgent)), "alg"},
		{"an untyped JWT", signed, vectorAgent, signTestClaim(vectorKey, `{"alg":"HS256","kid":"k1","typ":"JWT"}`, testPayload(exp, "s", vectorAgent)), "typ"},
		{"not three parts", signed, vectorAgent, parts[0] + "." + parts[1], "malformed"},
		{"padded base64", signed, vectorAgent, parts[0] + "=." + parts[1] + "." + parts[2], "malformed"},
		{"expired", signed, vectorAgent, signTestClaim(vectorKey, testHeader, testPayload(vectorIat.Add(-2*time.Minute).Unix(), "s", vectorAgent)), "expired"},
		{"no exp", signed, vectorAgent, signTestClaim(vectorKey, testHeader, `{"sid":"s","sub":"`+vectorAgent+`"}`), "exp"},
		{"exp too far ahead", signed, vectorAgent, signTestClaim(vectorKey, testHeader, testPayload(vectorIat.Add(25*time.Hour).Unix(), "s", vectorAgent)), "too far"},
		{"no sid", signed, vectorAgent, signTestClaim(vectorKey, testHeader, testPayload(exp, "", vectorAgent)), "session id"},
		{"a sid with a control character", signed, vectorAgent, signTestClaim(vectorKey, testHeader, testPayload(exp, `a\u0000b`, vectorAgent)), "session id"},
		{"a key the guard did not load", domain.AgentPolicy{SessionKeys: []string{"k1", "k9"}}, vectorAgent,
			signTestClaim(vectorKey, `{"alg":"HS256","kid":"k9","typ":"cigua-session+jwt"}`, testPayload(exp, "s", vectorAgent)), "not loaded"},
		{"an oversized claim", signed, vectorAgent, strings.Repeat("a", 5000), "too long"},
	}
	for _, tt := range tests {
		got, origin, err := ids.Resolve(tt.pol, tt.agent, SessionSources{Claim: tt.claim, Client: "fallback"})
		if !errors.Is(err, ErrSessionClaim) || !strings.Contains(err.Error(), tt.want) || got != "" || origin != "" {
			t.Errorf("%s: got %q %q %v, want ErrSessionClaim mentioning %q", tt.name, got, origin, err, tt.want)
		}
	}
	// A claim within a minute of its exp still passes (clock skew).
	late := &SessionIdentity{Keys: ids.Keys, Clock: fakes.Clock{T: vectorIat.Add(5*time.Minute + 30*time.Second)}}
	if got, _, err := late.Resolve(signed, vectorAgent, SessionSources{Claim: vectorClaim}); err != nil || got != "task-42" {
		t.Errorf("a claim 30 s past exp: %q %v", got, err)
	}
	// A nil resolver has no keys: a policy that names keys refuses claims.
	var none *SessionIdentity
	if _, _, err := none.Resolve(signed, vectorAgent, SessionSources{Claim: vectorClaim}); !errors.Is(err, ErrSessionClaim) {
		t.Errorf("no keys loaded: %v", err)
	}
	if got, origin, err := none.Resolve(clientPolicy(), vectorAgent, SessionSources{Client: "c"}); err != nil || got != "c" || origin != domain.SessionFromClient {
		t.Errorf("a nil resolver still applies the policy's source: %q %q %v", got, origin, err)
	}
}

func clientPolicy() domain.AgentPolicy {
	return domain.AgentPolicy{SessionSource: domain.SessionSourceClient}
}

// TestSessionIDBounds: a session id from any source is at most 1024 bytes
// of printable text, so it cannot break the keys it is part of.
func TestSessionIDBounds(t *testing.T) {
	ids := &SessionIdentity{Clock: fakes.Clock{T: vectorIat}}
	for _, in := range []SessionSources{
		{Gateway: strings.Repeat("g", domain.MaxSessionIDLen+1)},
		{Task: "a\nb"},
		{Client: "a\x00b"},
		{Client: "\xff\xfe"},
	} {
		if _, _, err := ids.Resolve(clientPolicy(), vectorAgent, in); !errors.Is(err, ErrSessionID) {
			t.Errorf("%+v: want ErrSessionID, got %v", in, err)
		}
	}
	if got, _, err := ids.Resolve(clientPolicy(), vectorAgent, SessionSources{Client: strings.Repeat("c", domain.MaxSessionIDLen)}); err != nil || len(got) != domain.MaxSessionIDLen {
		t.Errorf("an id of exactly the bound: %d %v", len(got), err)
	}
	// An ignored client id is not checked: it is not used.
	if _, origin, err := ids.Resolve(domain.AgentPolicy{}, vectorAgent, SessionSources{Client: "a\x00b"}); err != nil || origin != domain.SessionClientIgnored {
		t.Errorf("an ignored client id: %q %v", origin, err)
	}
}
