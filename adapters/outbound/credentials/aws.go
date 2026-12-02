package credentials

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/thureon/thureon/core/ports"
)

// AWSWebIdentity mints temporary AWS credentials with STS
// AssumeRoleWithWebIdentity, proving the broker's identity with its
// JWT-SVID (the IAM OIDC provider trusts the SPIRE issuer). AWS credentials
// are a key pair plus session token, not a header: they are returned in
// Credential.Fields and must be used to SigV4-sign the upstream request.
type AWSWebIdentity struct {
	Endpoint    string // default https://sts.amazonaws.com/
	RoleARN     string
	JWT         JWTSource
	JWTAudience string // audience of the JWT-SVID (default "sts.amazonaws.com")
	Region      string // copied to Fields["region"] for the signer
	HTTPClient  *http.Client
}

type awsResponse struct {
	Credentials struct {
		AccessKeyID     string `xml:"AccessKeyId"`
		SecretAccessKey string `xml:"SecretAccessKey"`
		SessionToken    string `xml:"SessionToken"`
		Expiration      string `xml:"Expiration"`
	} `xml:"AssumeRoleWithWebIdentityResult>Credentials"`
}

type awsError struct {
	Code string `xml:"Error>Code"`
}

// Mint implements ports.CredentialBroker.
func (a *AWSWebIdentity) Mint(ctx context.Context, r ports.MintRequest) (ports.Credential, error) {
	if a.RoleARN == "" || a.JWT == nil {
		return ports.Credential{}, errors.New("aws: role ARN and JWT source are required")
	}
	aud := a.JWTAudience
	if aud == "" {
		aud = "sts.amazonaws.com"
	}
	jwt, err := a.JWT.FetchJWT(ctx, aud)
	if err != nil {
		return ports.Credential{}, err
	}
	endpoint := a.Endpoint
	if endpoint == "" {
		endpoint = "https://sts.amazonaws.com/"
	}
	form := url.Values{
		"Action":           {"AssumeRoleWithWebIdentity"},
		"Version":          {"2011-06-15"},
		"RoleArn":          {a.RoleARN},
		"RoleSessionName":  {sessionName(r)},
		"WebIdentityToken": {jwt},
		// AWS accepts 900 s at minimum, which is also the broker's cap.
		"DurationSeconds": {strconv.FormatInt(seconds(r.TTL, 900), 10)},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return ports.Credential{}, fmt.Errorf("aws: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := clientOr(a.HTTPClient).Do(req)
	if err != nil {
		return ports.Credential{}, fmt.Errorf("aws sts %s: %w", hostOf(endpoint), stripURL(err))
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse))
	if err != nil {
		return ports.Credential{}, fmt.Errorf("aws sts: read: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		var e awsError
		_ = xml.Unmarshal(b, &e)
		if e.Code == "" {
			e.Code = "no error code"
		}
		return ports.Credential{}, fmt.Errorf("aws sts %s: HTTP %d (%s)", hostOf(endpoint), resp.StatusCode, e.Code)
	}
	var out awsResponse
	if err := xml.Unmarshal(b, &out); err != nil || out.Credentials.AccessKeyID == "" || out.Credentials.SecretAccessKey == "" {
		return ports.Credential{}, errors.New("aws sts: malformed response")
	}
	exp, _ := time.Parse(time.RFC3339, out.Credentials.Expiration)
	return ports.Credential{Audience: r.Audience, ExpiresAt: exp, Fields: map[string]string{
		"access_key_id": out.Credentials.AccessKeyID, "secret_access_key": out.Credentials.SecretAccessKey,
		"session_token": out.Credentials.SessionToken, "region": a.Region,
	}}, nil
}

// sessionName ties the AWS session to the agent and task (it appears in
// CloudTrail) without exposing the SPIFFE id's characters AWS rejects.
func sessionName(r ports.MintRequest) string {
	h := sha256.Sum256([]byte(r.Agent + "\x00" + r.Task))
	return "thureon-" + hex.EncodeToString(h[:12])
}
