package credentials

import (
	"context"
	"errors"
	"net/http"
	"net/url"

	"github.com/thureon/thureon/core/ports"
)

// AzureFederated mints a Microsoft Entra access token with a federated
// credential: the broker's JWT-SVID is the client assertion of an app
// registration that trusts the SPIRE issuer (client credentials flow).
type AzureFederated struct {
	Authority   string // default https://login.microsoftonline.com
	TenantID    string
	ClientID    string
	Scope       string // e.g. https://management.azure.com/.default
	JWT         JWTSource
	JWTAudience string // default api://AzureADTokenExchange
	HTTPClient  *http.Client
	Now         func() timeNow
}

// Mint implements ports.CredentialBroker.
func (a *AzureFederated) Mint(ctx context.Context, r ports.MintRequest) (ports.Credential, error) {
	if a.TenantID == "" || a.ClientID == "" || a.Scope == "" || a.JWT == nil {
		return ports.Credential{}, errors.New("azure: tenant, client id, scope and JWT source are required")
	}
	aud := a.JWTAudience
	if aud == "" {
		aud = "api://AzureADTokenExchange"
	}
	jwt, err := a.JWT.FetchJWT(ctx, aud)
	if err != nil {
		return ports.Credential{}, err
	}
	authority := a.Authority
	if authority == "" {
		authority = "https://login.microsoftonline.com"
	}
	now := nowOf(a.Now)
	tr, err := postForm(ctx, a.HTTPClient, authority+"/"+url.PathEscape(a.TenantID)+"/oauth2/v2.0/token", url.Values{
		"client_id": {a.ClientID}, "scope": {a.Scope}, "grant_type": {"client_credentials"},
		"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"}, "client_assertion": {jwt},
	}, nil)
	if err != nil {
		return ports.Credential{}, err
	}
	if tr.AccessToken == "" {
		return ports.Credential{}, errors.New("azure: response has no access_token")
	}
	return ports.Credential{Audience: r.Audience, Header: "Authorization", Value: bearer(tr.AccessToken), ExpiresAt: expiry(now, tr.ExpiresIn)}, nil
}
