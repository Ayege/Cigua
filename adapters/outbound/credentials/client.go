package credentials

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/thureon/thureon/core/ports"
)

// MintRequestJSON and MintResponseJSON are the wire format of
// POST /v1/mint on thureon-broker.
type MintRequestJSON struct {
	Agent        string `json:"agent"`
	Audience     string `json:"audience"`
	Tool         string `json:"tool,omitempty"`
	Task         string `json:"task,omitempty"`
	TTLSeconds   int64  `json:"ttl_seconds,omitempty"`
	SubjectToken string `json:"subject_token,omitempty"` // #nosec G117 -- request field, never logged
}

// MintResponseJSON is the broker's reply.
type MintResponseJSON struct {
	ID        string            `json:"id"`
	Audience  string            `json:"audience"`
	Header    string            `json:"header,omitempty"`
	Value     string            `json:"value,omitempty"`
	Fields    map[string]string `json:"fields,omitempty"`
	ExpiresAt time.Time         `json:"expires_at"`
	Error     string            `json:"error,omitempty"`
}

// ErrBrokerDenied is returned when the broker refuses a mint (403, 429).
var ErrBrokerDenied = errors.New("credential broker denied the request")

// Client calls thureon-broker over mTLS. It implements
// ports.CredentialBroker, so the guard can depend on the port only.
type Client struct {
	Endpoint   string       // https://thureon-broker:8443
	HTTPClient *http.Client // with ClientTLS
}

// Mint implements ports.CredentialBroker.
func (c *Client) Mint(ctx context.Context, r ports.MintRequest) (ports.Credential, error) {
	body, _ := json.Marshal(MintRequestJSON{Agent: r.Agent, Audience: r.Audience, Tool: r.Tool, Task: r.Task,
		TTLSeconds: int64(r.TTL / time.Second), SubjectToken: r.SubjectToken})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.Endpoint+"/v1/mint", bytes.NewReader(body))
	if err != nil {
		return ports.Credential{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := clientOr(c.HTTPClient).Do(req)
	if err != nil {
		return ports.Credential{}, fmt.Errorf("credential broker %s: %w", hostOf(c.Endpoint), stripURL(err))
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse))
	if err != nil {
		return ports.Credential{}, fmt.Errorf("credential broker: read: %w", err)
	}
	var out MintResponseJSON
	decErr := json.Unmarshal(b, &out)
	switch {
	case resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusTooManyRequests:
		return ports.Credential{}, fmt.Errorf("%w: %s", ErrBrokerDenied, out.Error)
	case resp.StatusCode != http.StatusOK:
		return ports.Credential{}, fmt.Errorf("credential broker: HTTP %d: %s", resp.StatusCode, out.Error)
	case decErr != nil:
		return ports.Credential{}, errors.New("credential broker: malformed response")
	case out.Audience != r.Audience:
		return ports.Credential{}, errors.New("credential broker: credential bound to another audience")
	}
	return ports.Credential{ID: out.ID, Audience: out.Audience, Header: out.Header, Value: out.Value, Fields: out.Fields, ExpiresAt: out.ExpiresAt}, nil
}

var _ ports.CredentialBroker = (*Client)(nil)
