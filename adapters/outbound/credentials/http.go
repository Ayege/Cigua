package credentials

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// maxResponse bounds every upstream response body (SEC-04).
const maxResponse = 1 << 20

// defaultClient is used when a source has no HTTPClient.
var defaultClient = &http.Client{Timeout: 10 * time.Second}

func clientOr(c *http.Client) *http.Client {
	if c != nil {
		return c
	}
	return defaultClient
}

// tokenResponse is an OAuth 2.0 token response (RFC 6749 §5.1, RFC 8693 §2.2).
type tokenResponse struct {
	AccessToken     string `json:"access_token"`
	IssuedTokenType string `json:"issued_token_type"`
	TokenType       string `json:"token_type"`
	ExpiresIn       int64  `json:"expires_in"`
	Error           string `json:"error"`
	// GCP iamcredentials generateAccessToken
	Token      string `json:"accessToken"`
	ExpireTime string `json:"expireTime"`
}

// postForm sends an application/x-www-form-urlencoded POST and decodes a
// JSON token response. Errors carry the status and the OAuth error code
// only, never the body: some servers echo the request.
func postForm(ctx context.Context, c *http.Client, endpoint string, form url.Values, header http.Header) (tokenResponse, error) {
	return doJSON(ctx, c, http.MethodPost, endpoint, strings.NewReader(form.Encode()), "application/x-www-form-urlencoded", header)
}

func doJSON(ctx context.Context, c *http.Client, method, endpoint string, body io.Reader, contentType string, header http.Header) (tokenResponse, error) {
	var tr tokenResponse
	req, err := http.NewRequestWithContext(ctx, method, endpoint, body)
	if err != nil {
		return tr, fmt.Errorf("token request: %w", err)
	}
	for k, vs := range header {
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	req.Header.Set("Accept", "application/json")
	resp, err := clientOr(c).Do(req)
	if err != nil {
		return tr, fmt.Errorf("token endpoint %s: %w", hostOf(endpoint), stripURL(err))
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse))
	if err != nil {
		return tr, fmt.Errorf("token endpoint %s: read: %w", hostOf(endpoint), err)
	}
	decErr := json.Unmarshal(b, &tr)
	if resp.StatusCode != http.StatusOK {
		code := tr.Error
		if code == "" {
			code = "no error code"
		}
		return tokenResponse{}, fmt.Errorf("token endpoint %s: HTTP %d (%s)", hostOf(endpoint), resp.StatusCode, code)
	}
	if decErr != nil {
		return tokenResponse{}, fmt.Errorf("token endpoint %s: malformed response", hostOf(endpoint))
	}
	return tr, nil
}

// stripURL drops the URL from a transport error: query strings can carry
// tokens, and errors end up in logs.
func stripURL(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return ue.Err
	}
	return err
}

// hostOf returns the host of a URL for error messages (no path or query,
// which can carry tokens).
// headerAuthorization is where bearer credentials go.
const headerAuthorization = "Authorization"

func hostOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "(invalid URL)"
	}
	return u.Host
}

// expiry turns expires_in into a deadline; zero when unknown.
func expiry(now time.Time, expiresIn int64) time.Time {
	if expiresIn <= 0 {
		return time.Time{}
	}
	return now.Add(time.Duration(expiresIn) * time.Second)
}

func bearer(token string) string { return "Bearer " + token }

// seconds renders a TTL for upstream APIs, at least min seconds.
func seconds(d time.Duration, minimum int64) int64 {
	s := int64(d / time.Second)
	if s < minimum {
		return minimum
	}
	return s
}
