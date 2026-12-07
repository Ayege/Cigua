package guard

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/ayege/cigua/core/domain"
)

// MCP authorization enforcement point (Phase 17.4, threat T134).
//
// MCP's authorization model is OAuth 2.1: the MCP server is a protected
// resource, clients present a bearer token issued for that resource, and the
// server must not accept tokens issued for anyone else or pass the client's
// token on to upstream APIs (token passthrough, the confused-deputy
// pattern). The guard enforces this in front of MCP servers that do not, or
// do not do it reliably:
//
//   - RFC 6750 bearer token in the Authorization header only: a credential
//     in the query string, a form body field and a repeated Authorization
//     line are refused with 400 invalid_request (B165);
//   - signature checked against the issuer's keys (JWKS, configured offline:
//     the guard does not fetch keys on the request path);
//   - optionally (RequireATJWT), the RFC 9068 typ "at+jwt", so another JWT
//     from the same issuer (an ID token) is not taken as an access token;
//   - iss, exp, nbf, and the audience bound to this resource (RFC 8707
//     resource indicators); a token for another audience is a confused
//     deputy or a passed-through token and is reported as CG-AG-008;
//   - required scopes;
//   - RFC 9728 protected-resource metadata served at
//     /.well-known/oauth-protected-resource, and 401 replies that point to it;
//   - the token is removed before the request reaches the MCP server, so the
//     server cannot pass it on. Upstream credentials come from the
//     credential broker (17.1), never from the client.
//
// PKCE (RFC 7636) is enforced by the authorization server, which the guard
// does not run. Only authorization servers that require S256 belong in
// AuthorizationServers.

// IDTokenMisuse is the catalog id for MCP token passthrough or a confused
// deputy (a token issued for another resource).
const IDTokenMisuse = "CG-AG-008" // #nosec G101 -- a catalog id, not a credential

// MCPAuthPolicy configures the enforcement point for one route.
type MCPAuthPolicy struct {
	// Resource is the canonical URI of the protected MCP server (RFC 8707);
	// tokens must carry it in aud.
	Resource string `json:"resource"`
	// Issuers lists the accepted token issuers with their keys.
	Issuers []MCPIssuer `json:"issuers"`
	// AuthorizationServers are advertised in the RFC 9728 metadata.
	AuthorizationServers []string `json:"authorizationServers"`
	// RequiredScopes must all appear in the token's scope claim.
	RequiredScopes []string `json:"requiredScopes,omitempty"`
	// KeepToken forwards the client's token to the MCP server. Off by
	// default: forwarding enables passthrough.
	KeepToken bool `json:"keepToken,omitempty"`
	// Leeway tolerates clock skew on exp and nbf (default 60 s).
	LeewaySeconds int `json:"leewaySeconds,omitempty"`
	// RequireATJWT refuses a token whose JOSE typ is not "at+jwt" (RFC 9068).
	RequireATJWT bool `json:"requireAtJwt,omitempty"`
}

// MCPIssuer is one trusted issuer.
type MCPIssuer struct {
	Issuer string          `json:"issuer"`
	JWKS   json.RawMessage `json:"jwks"` // {"keys":[...]} (RFC 7517)
	keys   map[string]crypto.PublicKey
}

// MetadataPath is where RFC 9728 protected-resource metadata is served.
const MetadataPath = "/.well-known/oauth-protected-resource"

// Compile parses the issuers' keys. It must succeed before the policy is used.
func (p *MCPAuthPolicy) Compile() error {
	if p.Resource == "" {
		return errors.New("mcpAuth: resource is required")
	}
	if len(p.Issuers) == 0 {
		return errors.New("mcpAuth: at least one issuer is required")
	}
	for i := range p.Issuers {
		is := &p.Issuers[i]
		if is.Issuer == "" {
			return fmt.Errorf("mcpAuth: issuer %d has no issuer URL", i)
		}
		keys, err := parseJWKS(is.JWKS)
		if err != nil {
			return fmt.Errorf("mcpAuth: issuer %s: %w", is.Issuer, err)
		}
		is.keys = keys
	}
	return nil
}

// Metadata returns the RFC 9728 document.
func (p *MCPAuthPolicy) Metadata() []byte {
	b, _ := json.Marshal(map[string]any{
		"resource":                 p.Resource,
		"authorization_servers":    p.AuthorizationServers,
		"scopes_supported":         p.RequiredScopes,
		"bearer_methods_supported": []string{"header"},
	})
	return b
}

// MCPAuthError is a refused token. Misuse marks a token issued for another
// resource (CG-AG-008).
type MCPAuthError struct {
	Reason string
	Misuse bool
	Scope  bool // insufficient scope (403) rather than invalid token (401)
	// Request marks a malformed request (400 invalid_request, RFC 6750
	// §3.1): a token sent another way than the Authorization header.
	Request bool
}

func (e *MCPAuthError) Error() string { return e.Reason }

// Status is the HTTP status for the refusal.
func (e *MCPAuthError) Status() int {
	switch {
	case e.Request:
		return http.StatusBadRequest
	case e.Scope:
		return http.StatusForbidden
	}
	return http.StatusUnauthorized
}

// Challenge is the WWW-Authenticate value (RFC 6750, RFC 9728).
func (p *MCPAuthPolicy) Challenge(e *MCPAuthError, metadataURL string) string {
	code := "invalid_token"
	switch {
	case e.Request:
		code = "invalid_request"
	case e.Scope:
		code = "insufficient_scope"
	}
	c := fmt.Sprintf(`Bearer error=%q, resource_metadata=%q`, code, metadataURL)
	if e.Scope && len(p.RequiredScopes) > 0 {
		c += fmt.Sprintf(`, scope=%q`, strings.Join(p.RequiredScopes, " "))
	}
	return c
}

// Verify checks the Authorization header value and returns the token's
// subject.
func (p *MCPAuthPolicy) Verify(authorization string, now time.Time) (string, *MCPAuthError) {
	scheme, tok, ok := strings.Cut(strings.TrimSpace(authorization), " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || strings.TrimSpace(tok) == "" {
		return "", &MCPAuthError{Reason: "missing bearer token"}
	}
	tok = strings.TrimSpace(tok)
	if strings.ContainsAny(tok, ", \t") {
		// A bearer token has no comma or white space (RFC 6750 §2.1): this
		// is repeated Authorization lines joined into one (RFC 9110 §5.3),
		// and the server might read another line than the one checked.
		return "", &MCPAuthError{Reason: "more than one Authorization value", Request: true}
	}
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return "", &MCPAuthError{Reason: "token is not a signed JWT"}
	}
	var hdr struct {
		Alg, Kid, Typ string
	}
	if err := decodeSegment(parts[0], &hdr); err != nil {
		return "", &MCPAuthError{Reason: "malformed token header"}
	}
	if p.RequireATJWT && !atJWT(hdr.Typ) {
		// RFC 9068 §4: an ID token or another JWT from the same issuer
		// is not an access token, even with the right audience.
		return "", &MCPAuthError{Reason: "token type is not at+jwt (RFC 9068)"}
	}
	var claims map[string]any
	if err := decodeSegment(parts[1], &claims); err != nil {
		return "", &MCPAuthError{Reason: "malformed token claims"}
	}
	iss, _ := claims["iss"].(string)
	var issuer *MCPIssuer
	for i := range p.Issuers {
		if p.Issuers[i].Issuer == iss {
			issuer = &p.Issuers[i]
		}
	}
	if issuer == nil {
		return "", &MCPAuthError{Reason: fmt.Sprintf("untrusted issuer %q", domain.CapField(iss))}
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return "", &MCPAuthError{Reason: "malformed token signature"}
	}
	if err := verifySignature(issuer.keys, hdr.Alg, hdr.Kid, []byte(parts[0]+"."+parts[1]), sig); err != nil {
		return "", &MCPAuthError{Reason: "invalid token signature: " + err.Error()}
	}
	leeway := time.Duration(p.LeewaySeconds) * time.Second
	if p.LeewaySeconds == 0 {
		leeway = time.Minute
	}
	exp, hasExp := numClaim(claims, "exp")
	if !hasExp {
		return "", &MCPAuthError{Reason: "token has no expiry"}
	}
	if now.After(time.Unix(exp, 0).Add(leeway)) {
		return "", &MCPAuthError{Reason: "token expired"}
	}
	if nbf, ok := numClaim(claims, "nbf"); ok && now.Add(leeway).Before(time.Unix(nbf, 0)) {
		return "", &MCPAuthError{Reason: "token not yet valid"}
	}
	aud := audiences(claims["aud"])
	if !slices.Contains(aud, p.Resource) {
		// A valid token from a trusted issuer, minted for another resource:
		// a client passing on a token it holds for something else, or a
		// server being used as a confused deputy.
		return "", &MCPAuthError{Reason: fmt.Sprintf("token audience %s is not this resource %s", domain.CapField(fmt.Sprint(aud)), p.Resource), Misuse: true}
	}
	if len(p.RequiredScopes) > 0 {
		have := strings.Fields(fmt.Sprint(claims["scope"]))
		if s, ok := claims["scp"].([]any); ok {
			for _, x := range s {
				have = append(have, fmt.Sprint(x))
			}
		}
		for _, want := range p.RequiredScopes {
			if !slices.Contains(have, want) {
				return "", &MCPAuthError{Reason: "token lacks scope " + want, Scope: true}
			}
		}
	}
	sub, _ := claims["sub"].(string)
	return sub, nil
}

// atJWT reports a JOSE typ of "at+jwt" or "application/at+jwt" (RFC 9068
// §2.1, §4). Media types compare without case, and a typ without "/" is
// read with "application/" in front (RFC 7515 §4.1.9).
func atJWT(typ string) bool {
	t := strings.ToLower(strings.TrimSpace(typ))
	if !strings.Contains(t, "/") {
		t = "application/" + t
	}
	return t == "application/at+jwt"
}

func decodeSegment(s string, v any) error {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

func numClaim(c map[string]any, k string) (int64, bool) {
	f, ok := c[k].(float64)
	return int64(f), ok
}

func audiences(v any) []string {
	switch a := v.(type) {
	case string:
		return []string{a}
	case []any:
		out := make([]string, 0, len(a))
		for _, x := range a {
			if s, ok := x.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

// verifySignature checks a JWS signature. Only asymmetric algorithms are
// accepted: "none" and HMAC (a shared secret the guard would have to hold)
// are refused.
func verifySignature(keys map[string]crypto.PublicKey, alg, kid string, signed, sig []byte) error {
	var cands []crypto.PublicKey
	if kid != "" {
		if k, ok := keys[kid]; ok {
			cands = append(cands, k)
		}
	} else {
		for _, k := range keys {
			cands = append(cands, k)
		}
	}
	if len(cands) == 0 {
		return fmt.Errorf("no key %q", domain.CapField(kid))
	}
	var h crypto.Hash
	switch alg {
	case "RS256", "PS256", "ES256":
		h = crypto.SHA256
	case "RS384", "PS384", "ES384":
		h = crypto.SHA384
	case "RS512", "PS512", "ES512":
		h = crypto.SHA512
	default:
		return fmt.Errorf("algorithm %q not accepted", domain.CapField(alg))
	}
	digest := hashOf(h, signed)
	for _, k := range cands {
		switch pk := k.(type) {
		case *rsa.PublicKey:
			if strings.HasPrefix(alg, "RS") && rsa.VerifyPKCS1v15(pk, h, digest, sig) == nil {
				return nil
			}
			if strings.HasPrefix(alg, "PS") && rsa.VerifyPSS(pk, h, digest, sig, nil) == nil {
				return nil
			}
		case *ecdsa.PublicKey:
			n := (pk.Curve.Params().BitSize + 7) / 8
			if strings.HasPrefix(alg, "ES") && len(sig) == 2*n {
				r, s := new(big.Int).SetBytes(sig[:n]), new(big.Int).SetBytes(sig[n:])
				if ecdsa.Verify(pk, digest, r, s) {
					return nil
				}
			}
		}
	}
	return errors.New("signature does not verify")
}

func hashOf(h crypto.Hash, b []byte) []byte {
	switch h {
	case crypto.SHA384:
		s := sha512.Sum384(b)
		return s[:]
	case crypto.SHA512:
		s := sha512.Sum512(b)
		return s[:]
	}
	s := sha256.Sum256(b)
	return s[:]
}

// parseJWKS reads RSA and EC public keys from a JWK set.
func parseJWKS(raw json.RawMessage) (map[string]crypto.PublicKey, error) {
	var set struct {
		Keys []struct {
			Kty, Kid, Use, Crv, N, E, X, Y string
		} `json:"keys"`
	}
	if err := json.Unmarshal(raw, &set); err != nil {
		return nil, fmt.Errorf("jwks: %w", err)
	}
	out := map[string]crypto.PublicKey{}
	for i, k := range set.Keys {
		if k.Use != "" && k.Use != "sig" {
			continue
		}
		id := k.Kid
		if id == "" {
			id = fmt.Sprintf("#%d", i)
		}
		b := func(s string) *big.Int {
			d, _ := base64.RawURLEncoding.DecodeString(s)
			return new(big.Int).SetBytes(d)
		}
		switch k.Kty {
		case "RSA":
			e := b(k.E)
			if k.N == "" || !e.IsInt64() || b(k.N).BitLen() < 2048 {
				return nil, fmt.Errorf("jwks: RSA key %s is missing or shorter than 2048 bits", id)
			}
			out[id] = &rsa.PublicKey{N: b(k.N), E: int(e.Int64())}
		case "EC":
			var c elliptic.Curve
			switch k.Crv {
			case "P-256":
				c = elliptic.P256()
			case "P-384":
				c = elliptic.P384()
			case "P-521":
				c = elliptic.P521()
			default:
				return nil, fmt.Errorf("jwks: EC key %s has unsupported curve %q", id, k.Crv)
			}
			// Uncompressed point 0x04||X||Y; ParseUncompressedPublicKey
			// rejects points that are not on the curve.
			size := (c.Params().BitSize + 7) / 8
			x, y := b(k.X).Bytes(), b(k.Y).Bytes()
			if len(x) > size || len(y) > size {
				return nil, fmt.Errorf("jwks: EC key %s has oversized coordinates", id)
			}
			point := make([]byte, 1+2*size)
			point[0] = 4
			copy(point[1+size-len(x):1+size], x)
			copy(point[1+2*size-len(y):], y)
			pk, err := ecdsa.ParseUncompressedPublicKey(c, point)
			if err != nil {
				return nil, fmt.Errorf("jwks: EC key %s is not on its curve", id)
			}
			out[id] = pk
		}
	}
	if len(out) == 0 {
		return nil, errors.New("jwks: no usable signing keys")
	}
	return out, nil
}

// AuthOutcome is the result of the MCP authorization check on request headers.
type AuthOutcome struct {
	// Refused is set when the request must not reach the MCP server; Status,
	// Body and Headers are the reply.
	Refused bool
	Status  int
	Body    []byte
	Headers map[string]string
	// StripAuthorization removes the client's token before forwarding.
	StripAuthorization bool
	// Metadata is set when the request is for the RFC 9728 document.
	Metadata bool
}

// AuthorizeHeaders applies the route's MCP authorization policy to a
// request, before its body is read: streamable-HTTP GET streams have no
// body, so the check cannot wait for one. host is the request authority,
// used to build the metadata URL.
func (e *Engine) AuthorizeHeaders(m Meta, method, host, authorization string) AuthOutcome {
	if out, ok := e.quarantined(m, domain.DirectionPrompt); ok {
		return AuthOutcome{Refused: true, Status: out.Status, Body: out.Body, Headers: map[string]string{"content-type": "application/json"}}
	}
	pol := e.mcpAuth(m.Route)
	if pol == nil {
		return AuthOutcome{}
	}
	path := m.Path
	if i := strings.IndexAny(path, "?#"); i >= 0 {
		path = path[:i]
	}
	if strings.HasPrefix(path, MetadataPath) {
		return AuthOutcome{Refused: true, Metadata: true, Status: http.StatusOK, Body: pol.Metadata(),
			Headers: map[string]string{"content-type": "application/json", "cache-control": "max-age=300"}}
	}
	if name, found := queryCredential(m.Path); found {
		// RFC 6750 §2.3 allows a token in the query; this resource takes it
		// only in the header ("bearer_methods_supported": ["header"]), and
		// MCP forbids the query. Stripping the header would leave this one
		// on its way to the server, so the request is refused (B165).
		reason := "credential in the query string (" + name + "); send the token in the Authorization header"
		if name == "" {
			reason = "the query string cannot be read"
		}
		return e.refuseMCPAuth(m, pol, host, &MCPAuthError{Reason: reason, Request: true})
	}
	if method == http.MethodOptions {
		return AuthOutcome{StripAuthorization: !pol.KeepToken}
	}
	now := time.Now()
	if e.Now != nil {
		now = e.Now()
	}
	if _, aerr := pol.Verify(authorization, now); aerr != nil {
		return e.refuseMCPAuth(m, pol, host, aerr)
	}
	return AuthOutcome{StripAuthorization: !pol.KeepToken}
}

// mcpAuth returns the MCP authorization policy of a route, or nil.
func (e *Engine) mcpAuth(route string) *MCPAuthPolicy {
	if e.MCPAuth == nil {
		return nil
	}
	return e.MCPAuth(route)
}

// refuseMCPAuth is the reply to a refused MCP request: the status and
// challenge of aerr, and a CG-AG-008 finding for a token minted for another
// resource.
func (e *Engine) refuseMCPAuth(m Meta, pol *MCPAuthPolicy, host string, aerr *MCPAuthError) AuthOutcome {
	metaURL := "https://" + host + MetadataPath
	reasons := []string{"MCP authorization: " + aerr.Reason}
	v := domain.Verdict{RequestID: m.RequestID, Action: domain.ActionBlock, Reasons: reasons}
	if aerr.Misuse && e.Inspect != nil {
		if d, f, ok := e.Inspect.Report(context.Background(), IDTokenMisuse, aerr.Reason, contentFor(m), v.Action); ok {
			v.Detections, v.Findings = append(v.Detections, d), append(v.Findings, f)
		}
	}
	e.observe(m.Route, domain.ProtocolMCP, domain.DirectionToolCall, v)
	body, _ := json.Marshal(map[string]any{"error": map[string]any{"message": "Cigua: " + aerr.Reason, "type": "mcp_unauthorized"}})
	return AuthOutcome{Refused: true, Status: aerr.Status(), Body: body,
		Headers: map[string]string{"content-type": "application/json", "www-authenticate": pol.Challenge(aerr, metaURL)}}
}
