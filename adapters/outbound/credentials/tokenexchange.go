package credentials

import (
	"context"
	"errors"
	"net/http"
	"net/url"

	"github.com/cigua/cigua/core/ports"
)

// RFC 8693 constants (URNs, not credentials).
//
//nolint:gosec // G101: these are protocol identifiers.
const (
	grantTokenExchange = "urn:ietf:params:oauth:grant-type:token-exchange"
	tokenTypeJWT       = "urn:ietf:params:oauth:token-type:jwt"
	tokenTypeAccess    = "urn:ietf:params:oauth:token-type:access_token"
)

// TokenExchange mints an access token with OAuth 2.0 Token Exchange
// (RFC 8693) against an STS such as Keycloak. The subject token is the
// agent's JWT-SVID (MintRequest.SubjectToken); the actor token, when Actor is
// set, is the broker's own JWT-SVID, so the STS sees the delegation
// "broker acting for agent" (RFC 8693 §4.1).
type TokenExchange struct {
	Endpoint   string // STS token endpoint
	ClientID   string // optional client authentication (HTTP Basic)
	Secret     string
	Audience   string   // value of the audience parameter (default: request audience)
	Resource   string   // optional RFC 8707 resource indicator
	Scopes     []string // optional
	Actor      JWTSource
	HTTPClient *http.Client
	Now        func() timeNow
}

// Mint implements ports.CredentialBroker.
func (t *TokenExchange) Mint(ctx context.Context, r ports.MintRequest) (ports.Credential, error) {
	if r.SubjectToken == "" {
		return ports.Credential{}, errors.New("token exchange needs the agent's JWT-SVID as subject token")
	}
	aud := t.Audience
	if aud == "" {
		aud = r.Audience
	}
	form := url.Values{
		"grant_type":           {grantTokenExchange},
		"subject_token":        {r.SubjectToken},
		"subject_token_type":   {tokenTypeJWT},
		"requested_token_type": {tokenTypeAccess},
		"audience":             {aud},
	}
	if t.Resource != "" {
		form.Set("resource", t.Resource)
	}
	if len(t.Scopes) > 0 {
		form.Set("scope", joinScopes(t.Scopes))
	}
	if t.Actor != nil {
		act, err := t.Actor.FetchJWT(ctx, aud)
		if err != nil {
			return ports.Credential{}, err
		}
		form.Set("actor_token", act)
		form.Set("actor_token_type", tokenTypeJWT)
	}
	h := http.Header{}
	if t.ClientID != "" {
		req, _ := http.NewRequest(http.MethodPost, "http://x", nil)
		req.SetBasicAuth(url.QueryEscape(t.ClientID), url.QueryEscape(t.Secret))
		h.Set(headerAuthorization, req.Header.Get(headerAuthorization))
	}
	now := nowOf(t.Now)
	tr, err := postForm(ctx, t.HTTPClient, t.Endpoint, form, h)
	if err != nil {
		return ports.Credential{}, err
	}
	if tr.AccessToken == "" {
		return ports.Credential{}, errors.New("token exchange: response has no access_token")
	}
	return ports.Credential{Audience: r.Audience, Header: headerAuthorization, Value: bearer(tr.AccessToken), ExpiresAt: expiry(now, tr.ExpiresIn)}, nil
}
