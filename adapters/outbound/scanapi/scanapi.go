// Package scanapi is a client for the thureon-guard Scan API approval
// endpoints, used by the `thureon approvals` commands and the console.
package scanapi

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"

	"github.com/thureon/thureon/core/domain"
)

// Client calls a Scan API.
type Client struct {
	BaseURL string // e.g. http://thureon-guard:8080
	// Token is the bearer key. Deciding approvals needs an approver key
	// (THUREON_APPROVER_KEYS on the guard).
	Token string
	HTTP  *http.Client // default: 10s timeout
}

type approvalJSON struct {
	ID        string         `json:"id"`
	Status    string         `json:"status"`
	Agent     string         `json:"agent"`
	Server    string         `json:"server"`
	Tool      string         `json:"tool"`
	Arguments map[string]any `json:"arguments"`
	Reason    string         `json:"reason"`
	Approver  string         `json:"approver"`
	Created   time.Time      `json:"created"`
	ExpiresAt time.Time      `json:"expires_at"`
}

func (a approvalJSON) domain() domain.Approval {
	return domain.Approval{ID: a.ID, Status: domain.ApprovalStatus(a.Status), Agent: a.Agent, Server: a.Server, Tool: a.Tool,
		Arguments: a.Arguments, Reason: a.Reason, Approver: a.Approver, Created: a.Created, ExpiresAt: a.ExpiresAt}
}

// Approvals lists approvals with the given status ("" for all).
func (c *Client) Approvals(ctx context.Context, status domain.ApprovalStatus) ([]domain.Approval, error) {
	var out struct {
		Approvals []approvalJSON `json:"approvals"`
	}
	if err := c.do(ctx, http.MethodGet, "/v1/approvals?status="+url.QueryEscape(string(status)), nil, &out); err != nil {
		return nil, err
	}
	as := make([]domain.Approval, 0, len(out.Approvals))
	for _, a := range out.Approvals {
		as = append(as, a.domain())
	}
	return as, nil
}

// Decide approves or denies a pending approval.
func (c *Client) Decide(ctx context.Context, id string, approve bool, reason string) (domain.Approval, error) {
	d := "deny"
	if approve {
		d = "approve"
	}
	body, _ := json.Marshal(map[string]string{"reason": reason})
	var out approvalJSON
	err := c.do(ctx, http.MethodPost, "/v1/approvals/"+url.PathEscape(id)+"/"+d, body, &out)
	return out.domain(), err
}

// Raw sends a request and returns the response body and status (CLI output).
func (c *Client) Raw(ctx context.Context, method, path string, body []byte, header http.Header) ([]byte, int, error) {
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, bytes.NewReader(body))
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	for k, vs := range header {
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	hc := c.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: 10 * time.Second}
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	return b, resp.StatusCode, err
}

func (c *Client) do(ctx context.Context, method, path string, body []byte, out any) error {
	b, code, err := c.Raw(ctx, method, path, body, nil)
	if err != nil {
		return err
	}
	if code >= 300 {
		var e struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(b, &e)
		if e.Error == "" {
			e.Error = http.StatusText(code)
		}
		return fmt.Errorf("scan api %s %s: %d %s", method, path, code, e.Error)
	}
	return json.Unmarshal(b, out)
}
