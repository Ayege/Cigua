package guard

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports/fakes"
)

const resource = "https://mcp.acme.example/mcp"

var now = time.Unix(1_800_000_000, 0)

type signer struct {
	ec  *ecdsa.PrivateKey
	rsa *rsa.PrivateKey
}

func newSigner(t testing.TB) signer {
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rk, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return signer{ec, rk}
}

func b64u(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func (s signer) jwks() json.RawMessage {
	pad := func(i *big.Int) []byte { b := make([]byte, 32); i.FillBytes(b); return b }
	b, _ := json.Marshal(map[string]any{"keys": []any{
		map[string]any{"kty": "EC", "kid": "ec1", "crv": "P-256", "x": b64u(pad(s.ec.X)), "y": b64u(pad(s.ec.Y)), "use": "sig"},
		map[string]any{"kty": "RSA", "kid": "rsa1", "n": b64u(s.rsa.N.Bytes()), "e": b64u(big.NewInt(int64(s.rsa.E)).Bytes())},
	}})
	return b
}

// token signs claims with alg (ES256 or RS256), or returns an unsigned or
// HMAC token for the refusal cases.
func (s signer) token(t testing.TB, alg, kid string, claims map[string]any) string {
	h, _ := json.Marshal(map[string]any{"alg": alg, "kid": kid, "typ": "at+jwt"})
	c, _ := json.Marshal(claims)
	in := b64u(h) + "." + b64u(c)
	d := sha256.Sum256([]byte(in))
	var sig []byte
	switch alg {
	case "ES256":
		r, ss, err := ecdsa.Sign(rand.Reader, s.ec, d[:])
		if err != nil {
			t.Fatal(err)
		}
		sig = make([]byte, 64)
		r.FillBytes(sig[:32])
		ss.FillBytes(sig[32:])
	case "RS256":
		var err error
		if sig, err = rsa.SignPKCS1v15(rand.Reader, s.rsa, crypto.SHA256, d[:]); err != nil {
			t.Fatal(err)
		}
	default:
		sig = []byte("x")
	}
	return in + "." + b64u(sig)
}

func claims(over map[string]any) map[string]any {
	c := map[string]any{"iss": "https://auth.acme.example", "sub": "user-1", "aud": resource,
		"exp": now.Add(5 * time.Minute).Unix(), "scope": "mcp:tools read"}
	for k, v := range over {
		if v == nil {
			delete(c, k)
		} else {
			c[k] = v
		}
	}
	return c
}

func policy(t testing.TB, s signer) *MCPAuthPolicy {
	p := &MCPAuthPolicy{Resource: resource, RequiredScopes: []string{"mcp:tools"},
		AuthorizationServers: []string{"https://auth.acme.example"},
		Issuers:              []MCPIssuer{{Issuer: "https://auth.acme.example", JWKS: s.jwks()}}}
	if err := p.Compile(); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestMCPTokenVerification(t *testing.T) {
	s := newSigner(t)
	other := newSigner(t)
	p := policy(t, s)
	cases := []struct {
		name, auth string
		misuse     bool
		status     int // 0: accepted
	}{
		{"ES256 valid", "Bearer " + s.token(t, "ES256", "ec1", claims(nil)), false, 0},
		{"RS256 valid, aud array", "Bearer " + s.token(t, "RS256", "rsa1", claims(map[string]any{"aud": []any{"x", resource}})), false, 0},
		{"lower-case scheme", "bearer " + s.token(t, "ES256", "ec1", claims(nil)), false, 0},
		{"missing header", "", false, 401},
		{"basic auth", "Basic dXNlcjpwYXNz", false, 401},
		{"opaque token", "Bearer abc123", false, 401},
		{"alg none", "Bearer " + s.token(t, "none", "", claims(nil)), false, 401},
		{"HS256 (shared secret)", "Bearer " + s.token(t, "HS256", "ec1", claims(nil)), false, 401},
		{"signed by another key", "Bearer " + other.token(t, "ES256", "ec1", claims(nil)), false, 401},
		{"untrusted issuer", "Bearer " + s.token(t, "ES256", "ec1", claims(map[string]any{"iss": "https://evil.example"})), false, 401},
		{"expired", "Bearer " + s.token(t, "ES256", "ec1", claims(map[string]any{"exp": now.Add(-time.Hour).Unix()})), false, 401},
		{"no expiry", "Bearer " + s.token(t, "ES256", "ec1", claims(map[string]any{"exp": nil})), false, 401},
		{"not yet valid", "Bearer " + s.token(t, "ES256", "ec1", claims(map[string]any{"nbf": now.Add(time.Hour).Unix()})), false, 401},
		{"token for another resource (passthrough)", "Bearer " + s.token(t, "ES256", "ec1", claims(map[string]any{"aud": "https://api.github.com"})), true, 401},
		{"no audience", "Bearer " + s.token(t, "ES256", "ec1", claims(map[string]any{"aud": nil})), true, 401},
		{"missing scope", "Bearer " + s.token(t, "ES256", "ec1", claims(map[string]any{"scope": "read"})), false, 403},
		// B165: repeated Authorization lines, joined as one field.
		{"two header lines", "Bearer " + s.token(t, "ES256", "ec1", claims(nil)) + ", Bearer " + s.token(t, "ES256", "ec1", claims(nil)), false, 400},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			sub, err := p.Verify(c.auth, now)
			if c.status == 0 {
				if err != nil || sub != "user-1" {
					t.Fatalf("want accepted, got %v", err)
				}
				return
			}
			if err == nil || err.Status() != c.status || err.Misuse != c.misuse {
				t.Fatalf("want %d misuse=%v, got %+v", c.status, c.misuse, err)
			}
		})
	}
}

// TestMCPAuthReasonsCapTokenValues (B174): the refusal reason names values
// from an unverified token (issuer, key id, algorithm) or from a token for
// another resource (audience). They reach the finding, the decision log and
// the reply, so each is capped by domain.CapField: 253 bytes and "…".
func TestMCPAuthReasonsCapTokenValues(t *testing.T) {
	s := newSigner(t)
	p := policy(t, s)
	long := func(prefix string) string { return prefix + strings.Repeat("a", 5000) + "\nlevel=INFO msg=forged" }
	cut := func(prefix string) string { return prefix + strings.Repeat("a", 253-len(prefix)) + "…" }
	cases := []struct {
		name, token, want string
	}{
		{"issuer", s.token(t, "ES256", "ec1", claims(map[string]any{"iss": long("https://evil.example/")})),
			`untrusted issuer "` + cut("https://evil.example/") + `"`},
		{"key id", s.token(t, "ES256", long("kid-"), claims(nil)),
			`invalid token signature: no key "` + cut("kid-") + `"`},
		{"algorithm", s.token(t, long("ES"), "ec1", claims(nil)),
			`invalid token signature: algorithm "` + cut("ES") + `" not accepted`},
		{"audience", s.token(t, "ES256", "ec1", claims(map[string]any{"aud": long("https://other.example/")})),
			"token audience " + cut("[https://other.example/") + " is not this resource " + resource},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := p.Verify("Bearer "+c.token, now)
			if err == nil {
				t.Fatal("accepted")
			}
			if err.Reason != c.want {
				t.Fatalf("reason (%d bytes)\n got %q\nwant %q", len(err.Reason), err.Reason, c.want)
			}
		})
	}
}

func TestMCPPolicyCompileRejectsBadKeys(t *testing.T) {
	for name, jwks := range map[string]string{
		"empty":     `{"keys":[]}`,
		"short RSA": `{"keys":[{"kty":"RSA","n":"` + b64u(big.NewInt(12345).Bytes()) + `","e":"AQAB"}]}`,
		"off-curve": `{"keys":[{"kty":"EC","crv":"P-256","x":"` + b64u([]byte{1}) + `","y":"` + b64u([]byte{2}) + `"}]}`,
		"not json":  `nope`,
		"enc only":  `{"keys":[{"kty":"RSA","use":"enc","n":"x","e":"AQAB"}]}`,
		"bad curve": `{"keys":[{"kty":"EC","crv":"secp256k1","x":"AA","y":"AA"}]}`,
	} {
		p := &MCPAuthPolicy{Resource: resource, Issuers: []MCPIssuer{{Issuer: "i", JWKS: json.RawMessage(jwks)}}}
		if p.Compile() == nil {
			t.Errorf("%s: compile must fail", name)
		}
	}
	if (&MCPAuthPolicy{}).Compile() == nil {
		t.Error("a policy without resource must fail")
	}
}

func authEngine(t *testing.T) (*Engine, signer) {
	e, _ := newEngine(t)
	cat, _ := domain.NewCatalog([]domain.CatalogEntry{{ID: IDTokenMisuse, Title: "token misuse", Category: domain.CategoryAgent, DefaultSeverity: domain.SeverityHigh, OCSFClass: 2004}})
	e.Inspect.Catalog = cat
	s := newSigner(t)
	p := policy(t, s)
	e.Routes = routesWith(func(route string, r *Route) {
		if route == "mcp" {
			r.MCPAuth = p
		}
	})
	e.Now = func() time.Time { return now }
	return e, s
}

func TestAuthorizeHeaders(t *testing.T) {
	e, s := authEngine(t)
	m := Meta{RequestID: "r", Route: "mcp", Path: "/mcp"}
	if out := e.AuthorizeHeaders(m, "POST", "mcp.acme.example", "Bearer "+s.token(t, "ES256", "ec1", claims(nil))); out.Refused || !out.StripAuthorization {
		t.Fatalf("valid token: %+v", out)
	}
	out := e.AuthorizeHeaders(m, "GET", "mcp.acme.example", "")
	if !out.Refused || out.Status != 401 || !strings.Contains(out.Headers["www-authenticate"], `resource_metadata="https://mcp.acme.example/.well-known/oauth-protected-resource"`) {
		t.Fatalf("missing token on a GET stream must be refused with a challenge: %+v", out)
	}
	meta := e.AuthorizeHeaders(Meta{Route: "mcp", Path: MetadataPath}, "GET", "h", "")
	var doc map[string]any
	if !meta.Metadata || json.Unmarshal(meta.Body, &doc) != nil || doc["resource"] != resource {
		t.Fatalf("RFC 9728 metadata: %+v %s", meta, meta.Body)
	}
	if out := e.AuthorizeHeaders(Meta{Route: "chat", Path: "/v1/chat/completions"}, "POST", "h", ""); out.Refused || out.StripAuthorization {
		t.Fatalf("routes without a policy are untouched: %+v", out)
	}
	if out := e.AuthorizeHeaders(m, "OPTIONS", "h", ""); out.Refused {
		t.Fatal("CORS preflight carries no token")
	}
}

func TestPassedThroughTokenIsReported(t *testing.T) {
	e, s := authEngine(t)
	pub := &fakes.Publisher{}
	e.Inspect.Publisher = pub
	tok := s.token(t, "ES256", "ec1", claims(map[string]any{"aud": "https://api.github.com"}))
	out := e.AuthorizeHeaders(Meta{RequestID: "r", Route: "mcp", Path: "/mcp", Agent: "spiffe://a/b"}, "POST", "h", "Bearer "+tok)
	if !out.Refused || len(pub.Findings) != 1 || pub.Findings[0].DetectionID != IDTokenMisuse {
		t.Fatalf("want refusal and one CG-AG-008 finding, got %+v %+v", out, pub.Findings)
	}
	if strings.Contains(pub.Findings[0].Message+pub.Findings[0].Evidence, tok) {
		t.Fatal("the token must never appear in a finding")
	}
}

// B527: the finding of a refused token names the session, so a playbook on
// it records the session too.
func TestPassedThroughTokenFindingNamesTheSession(t *testing.T) {
	e, s := authEngine(t)
	pub := &fakes.Publisher{}
	e.Inspect.Publisher = pub
	tok := s.token(t, "ES256", "ec1", claims(map[string]any{"aud": "https://api.github.com"}))
	e.AuthorizeHeaders(Meta{RequestID: "r", Route: "mcp", Path: "/mcp", Agent: "spiffe://a/b", Session: "sess-9"}, "POST", "h", "Bearer "+tok)
	if len(pub.Findings) != 1 || pub.Findings[0].Attributes["session"] != "sess-9" {
		t.Fatalf("finding attributes: %+v", pub.Findings)
	}
}

// B527, the other caller: a tool call no AgentPolicy covers (CG-AG-004) is
// a finding with the session and its source too, and so is its decision.
func TestUnmatchedToolCallNamesTheSession(t *testing.T) {
	e, _ := newEngine(t)
	cat, _ := domain.NewCatalog([]domain.CatalogEntry{{ID: "CG-AG-004", Title: "no policy", Category: domain.CategoryAgent, DefaultSeverity: domain.SeverityHigh, OCSFClass: 2004}})
	pub, sink := &fakes.Publisher{}, &eventSink{}
	log := &app.DecisionLog{Publisher: sink, Clock: fakes.Clock{}, IDs: &fakes.IDGen{}}
	e.Inspect.Catalog, e.Inspect.Publisher, e.ToolCalls.Decisions = cat, pub, log
	e.AgentPolicy = func(string) (domain.AgentPolicy, bool) { return domain.AgentPolicy{}, false }
	e.RequireAgentPolicy = true
	call := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"lookup","arguments":{"q":"x"}}}`
	e.Request(context.Background(), Meta{Path: "/mcp", Agent: "spiffe://a/b", Session: "sess-4", SessionSource: domain.SessionOrigin("claim")}, []byte(call))
	if len(pub.Findings) != 1 || pub.Findings[0].DetectionID != "CG-AG-004" || pub.Findings[0].Attributes["session"] != "sess-4" {
		t.Fatalf("findings: %+v", pub.Findings)
	}
	if len(sink.events) != 1 || sink.events[0].Session != "sess-4" || sink.events[0].SessionSource != "claim" {
		t.Fatalf("decision events: %+v", sink.events)
	}
}

// tokenWithHeader signs claims with ES256 under a JOSE header of the test's
// choosing (typ given or left out).
func (s signer) tokenWithHeader(t testing.TB, hdr map[string]any, claims map[string]any) string {
	h, _ := json.Marshal(hdr)
	c, _ := json.Marshal(claims)
	in := b64u(h) + "." + b64u(c)
	d := sha256.Sum256([]byte(in))
	r, ss, err := ecdsa.Sign(rand.Reader, s.ec, d[:])
	if err != nil {
		t.Fatal(err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	ss.FillBytes(sig[32:])
	return in + "." + b64u(sig)
}

// B165: RFC 9068 §4 says a resource server verifies that typ is "at+jwt" or
// "application/at+jwt". The check is off by default (issuers that predate
// RFC 9068 send "JWT" or no typ) and RequireATJWT turns it on.
func TestMCPAccessTokenType(t *testing.T) {
	s := newSigner(t)
	cases := []struct {
		name    string
		hdr     map[string]any
		require bool
		ok      bool
	}{
		{"at+jwt, required", map[string]any{"alg": "ES256", "kid": "ec1", "typ": "at+jwt"}, true, true},
		{"application/at+jwt, required", map[string]any{"alg": "ES256", "kid": "ec1", "typ": "application/at+jwt"}, true, true},
		{"AT+JWT in another case, required", map[string]any{"alg": "ES256", "kid": "ec1", "typ": "AT+JWT"}, true, true},
		{"JWT, required", map[string]any{"alg": "ES256", "kid": "ec1", "typ": "JWT"}, true, false},
		{"no typ, required", map[string]any{"alg": "ES256", "kid": "ec1"}, true, false},
		{"an ID token type, required", map[string]any{"alg": "ES256", "kid": "ec1", "typ": "id_token+jwt"}, true, false},
		{"JWT, off by default", map[string]any{"alg": "ES256", "kid": "ec1", "typ": "JWT"}, false, true},
		{"no typ, off by default", map[string]any{"alg": "ES256", "kid": "ec1"}, false, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := policy(t, s)
			p.RequireATJWT = c.require
			_, err := p.Verify("Bearer "+s.tokenWithHeader(t, c.hdr, claims(nil)), now)
			if c.ok != (err == nil) {
				t.Fatalf("accepted=%v, want %v (%v)", err == nil, c.ok, err)
			}
			if err != nil && err.Status() != 401 {
				t.Fatalf("status %d, want 401", err.Status())
			}
		})
	}
}

// B165: on an MCP OAuth route the token travels only in the Authorization
// header (RFC 6750 §2.1; MCP authorization: "MUST NOT" in the query). A
// token in the query string (§2.3) is refused at headers with 400
// invalid_request (§3.1), even beside a valid header token, so it never
// reaches the MCP server.
func TestMCPQueryTokenIsRefused(t *testing.T) {
	e, s := authEngine(t)
	tok := s.token(t, "ES256", "ec1", claims(nil))
	for _, c := range []struct{ name, path, auth string }{
		{"access_token beside a header token", "/mcp?access_token=" + tok, "Bearer " + tok},
		{"access_token alone", "/mcp?access_token=" + tok, ""},
		{"access_token after ;", "/mcp?x=1;access_token=" + tok, "Bearer " + tok},
		{"percent-encoded name", "/mcp?access%5Ftoken=" + tok, "Bearer " + tok},
		{"another credential parameter", "/mcp?api_key=abc", "Bearer " + tok},
	} {
		t.Run(c.name, func(t *testing.T) {
			out := e.AuthorizeHeaders(Meta{RequestID: "r", Route: "mcp", Path: c.path}, "POST", "mcp.acme.example", c.auth)
			if !out.Refused || out.Status != 400 || !strings.Contains(out.Headers["www-authenticate"], `error="invalid_request"`) {
				t.Fatalf("want 400 invalid_request, got %+v", out)
			}
			if strings.Contains(string(out.Body), tok) {
				t.Fatal("the token must not be echoed")
			}
		})
	}
	// Routes without an MCP policy keep their own rules.
	if out := e.AuthorizeHeaders(Meta{Route: "chat", Path: "/x?access_token=abc"}, "POST", "h", ""); out.Refused {
		t.Fatalf("a route without a policy is untouched: %+v", out)
	}
}

// B165: a token in a form body (RFC 6750 §2.2) is refused on an MCP OAuth
// route when the body is read, with 400.
func TestMCPBodyTokenIsRefused(t *testing.T) {
	e, s := authEngine(t)
	tok := s.token(t, "ES256", "ec1", claims(nil))
	form := "application/x-www-form-urlencoded"
	cases := []struct {
		name, route, ct, body string
		refused               bool
	}{
		{"form field", "mcp", form, "access_token=" + tok, true},
		{"form field after another", "mcp", form, "a=1&access_token=" + tok, true},
		{"form field after ;", "mcp", form, "a=1;access_token=" + tok, true},
		// A form reader finds "access_token=x" in this JSON body; the JSON
		// reader does not. The content type says form, so it is refused.
		{"form type on a JSON body", "mcp", form, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"lookup","arguments":{"q":"&access_token=x"}}}`, true},
		{"multipart field", "mcp", mpType, multipartBody(formField("access_token", tok)), true},
		{"JSON-RPC body", "mcp", "application/json", lookupCall, false},
		{"form field on a route without a policy", "chat", form, "access_token=x", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			out := e.Request(context.Background(), Meta{RequestID: "r", Route: c.route, Path: "/mcp", ContentType: c.ct}, []byte(c.body))
			if got := out.Action == domain.ActionBlock && out.Status == 400; got != c.refused {
				t.Fatalf("refused=%v, want %v: %v %d %v", got, c.refused, out.Action, out.Status, out.Reasons)
			}
			if strings.Contains(string(out.Body), tok) {
				t.Fatal("the token must not be echoed")
			}
		})
	}
}
