package credentials

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"time"

	"github.com/cigua/cigua/core/ports"
)

// GCPWorkloadIdentity mints a Google access token through Workload Identity
// Federation: the broker's JWT-SVID is exchanged at the Security Token
// Service, and, when ServiceAccount is set, the federated token is used to
// impersonate that service account for a token of the requested lifetime.
type GCPWorkloadIdentity struct {
	STSEndpoint    string // default https://sts.googleapis.com/v1/token
	IAMEndpoint    string // default https://iamcredentials.googleapis.com
	Audience       string // //iam.googleapis.com/projects/N/locations/global/workloadIdentityPools/P/providers/X
	ServiceAccount string // optional email to impersonate
	Scopes         []string
	JWT            JWTSource
	HTTPClient     *http.Client
	Now            func() timeNow
}

// Mint implements ports.CredentialBroker.
func (g *GCPWorkloadIdentity) Mint(ctx context.Context, r ports.MintRequest) (ports.Credential, error) {
	if g.Audience == "" || g.JWT == nil {
		return ports.Credential{}, errors.New("gcp: workload identity audience and JWT source are required")
	}
	jwt, err := g.JWT.FetchJWT(ctx, g.Audience)
	if err != nil {
		return ports.Credential{}, err
	}
	scopes := g.Scopes
	if len(scopes) == 0 {
		scopes = []string{"https://www.googleapis.com/auth/cloud-platform"}
	}
	sts := g.STSEndpoint
	if sts == "" {
		sts = "https://sts.googleapis.com/v1/token"
	}
	now := nowOf(g.Now)
	tr, err := postForm(ctx, g.HTTPClient, sts, url.Values{
		"grant_type": {grantTokenExchange}, "audience": {g.Audience}, "scope": {joinScopes(scopes)},
		"requested_token_type": {tokenTypeAccess}, "subject_token_type": {tokenTypeJWT}, "subject_token": {jwt},
	}, nil)
	if err != nil {
		return ports.Credential{}, err
	}
	if tr.AccessToken == "" {
		return ports.Credential{}, errors.New("gcp sts: response has no access_token")
	}
	if g.ServiceAccount == "" {
		return ports.Credential{Audience: r.Audience, Header: headerAuthorization, Value: bearer(tr.AccessToken), ExpiresAt: expiry(now, tr.ExpiresIn)}, nil
	}
	iam := g.IAMEndpoint
	if iam == "" {
		iam = "https://iamcredentials.googleapis.com"
	}
	body, _ := json.Marshal(map[string]any{"scope": scopes, "lifetime": time.Duration(seconds(r.TTL, 60) * int64(time.Second)).String()})
	endpoint := iam + "/v1/projects/-/serviceAccounts/" + url.PathEscape(g.ServiceAccount) + ":generateAccessToken"
	ir, err := doJSON(ctx, g.HTTPClient, http.MethodPost, endpoint, bytes.NewReader(body), "application/json",
		http.Header{headerAuthorization: {bearer(tr.AccessToken)}})
	if err != nil {
		return ports.Credential{}, err
	}
	if ir.Token == "" {
		return ports.Credential{}, errors.New("gcp iamcredentials: response has no accessToken")
	}
	exp, _ := time.Parse(time.RFC3339, ir.ExpireTime)
	return ports.Credential{Audience: r.Audience, Header: headerAuthorization, Value: bearer(ir.Token), ExpiresAt: exp}, nil
}
