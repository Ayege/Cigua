// Package scanapi is a client for the cigua-guard Scan API: the approval and
// quarantine endpoints (approver key), the guard's deployment status
// (ADR-0074) and the search endpoints of a guard or the cigua-store worker
// (query key, ADR-0028), including its alert rules and suppressions
// (ADR-0030). Every `cigua` command that calls an API and the console use it.
// No call follows a redirect, and the URL must be https, or http to a
// loopback host: the key goes to BaseURL only, and not in clear text across a
// network unless AllowInsecureHTTP says so.
package scanapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/ayege/cigua/core/domain"
	sdk "github.com/ayege/cigua/sdk/go/scanapi"
)

// Client calls a Scan API.
type Client struct {
	BaseURL string // e.g. http://cigua-guard:8080
	// Token is the bearer key. Deciding approvals needs an approver key
	// (CIGUA_APPROVER_KEYS on the guard).
	Token string
	HTTP  *http.Client // default: 10s timeout
	// AllowInsecureHTTP allows http to a host that is not loopback. The key
	// and the content then cross the network in clear text: set it only
	// where the network encrypts for you (a service mesh with mTLS).
	AllowInsecureHTTP bool
}

// sdkOptions are the options of the SDK client that carry this client's
// transport policy.
func (c *Client) sdkOptions() []sdk.Option {
	opts := []sdk.Option{sdk.WithAPIKey(c.Token)}
	if c.AllowInsecureHTTP {
		opts = append(opts, sdk.WithInsecureHTTP())
	}
	if c.HTTP != nil {
		opts = append(opts, sdk.WithHTTPClient(c.HTTP))
	}
	return opts
}

// base is BaseURL without a trailing slash, once the SDK client accepts it:
// one rule decides which URLs may carry a key (https, or http to loopback,
// or http anywhere with AllowInsecureHTTP). The URL is not echoed in the
// error, since it may hold a credential.
func (c *Client) base() (string, error) {
	if _, err := sdk.New(c.BaseURL, c.sdkOptions()...); err != nil {
		if _, lifted := sdk.New(c.BaseURL, append(c.sdkOptions(), sdk.WithInsecureHTTP())...); lifted == nil {
			// Only the clear-text rule refused it: name the way around.
			return "", fmt.Errorf("%w (%s=1 allows it; set it only where the network encrypts for you)", err, InsecureHTTPEnv)
		}
		return "", err
	}
	return strings.TrimRight(c.BaseURL, "/"), nil
}

// InsecureHTTPEnv is the environment variable by which the commands set
// AllowInsecureHTTP.
const InsecureHTTPEnv = "CIGUA_ALLOW_INSECURE_HTTP"

type approvalJSON struct {
	ID        string         `json:"id"`
	Status    string         `json:"status"`
	Agent     string         `json:"agent"`
	Server    string         `json:"server"`
	Tool      string         `json:"tool"`
	Session   string         `json:"session"`
	Arguments map[string]any `json:"arguments"`
	Reason    string         `json:"reason"`
	Approver  string         `json:"approver"`
	DecidedBy string         `json:"decided_by"`
	Created   time.Time      `json:"created"`
	Decided   time.Time      `json:"decided"`
	ExpiresAt time.Time      `json:"expires_at"`
	// Held is nil from a guard that keeps no detail.
	Held *domain.HoldDetail `json:"held"`
}

func (a approvalJSON) domain() domain.Approval {
	return domain.Approval{ID: a.ID, Status: domain.ApprovalStatus(a.Status), Agent: a.Agent, Server: a.Server, Tool: a.Tool, Session: a.Session,
		Arguments: a.Arguments, Reason: a.Reason, Approver: a.Approver, DecidedBy: a.DecidedBy, Created: a.Created, Decided: a.Decided, ExpiresAt: a.ExpiresAt, Held: a.Held}
}

// DecodeApprovals reads the reply of GET /v1/approvals, as `cigua approvals
// list` prints it: {"approvals": [...]}.
func DecodeApprovals(b []byte) ([]domain.Approval, error) {
	var out struct {
		Approvals []approvalJSON `json:"approvals"`
	}
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, fmt.Errorf("approvals: %w", err)
	}
	as := make([]domain.Approval, 0, len(out.Approvals))
	for _, a := range out.Approvals {
		as = append(as, a.domain())
	}
	return as, nil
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
	return c.DecideFor(ctx, id, approve, "", reason)
}

// DecideFor is Decide naming the person who made the decision through the
// key ("" for none). A guard records the name only when its status says
// approval_decided_by; an older one ignores it.
func (c *Client) DecideFor(ctx context.Context, id string, approve bool, person, reason string) (domain.Approval, error) {
	d := "deny"
	if approve {
		d = "approve"
	}
	in := map[string]string{"reason": reason}
	if person != "" {
		in["decided_by"] = person
	}
	body, _ := json.Marshal(in)
	var out approvalJSON
	err := c.do(ctx, http.MethodPost, "/v1/approvals/"+url.PathEscape(id)+"/"+d, body, &out)
	return out.domain(), err
}

// Quarantines lists the agents quarantined at the guard (kill switch).
func (c *Client) Quarantines(ctx context.Context) ([]domain.Quarantine, error) {
	var out struct {
		Quarantines []struct {
			Agent  string    `json:"agent"`
			Reason string    `json:"reason"`
			By     string    `json:"by"`
			Since  time.Time `json:"since"`
			Until  time.Time `json:"until"`
			Source string    `json:"source"`
		} `json:"quarantines"`
	}
	if err := c.do(ctx, http.MethodGet, "/v1/quarantine", nil, &out); err != nil {
		return nil, err
	}
	qs := make([]domain.Quarantine, 0, len(out.Quarantines))
	for _, q := range out.Quarantines {
		qs = append(qs, domain.Quarantine{Agent: q.Agent, Reason: q.Reason, By: q.By, Since: q.Since, Until: q.Until, Source: q.Source})
	}
	return qs, nil
}

// Status reads how the guard is deployed (GET /v1/status, ADR-0074; a query
// or approver key) with the SDK's client, so one decoder reads the answer. An
// answer that does not name the version, the default profile and both stores
// is not a guard's status: it is an error, never settings at their zero
// values.
func (c *Client) Status(ctx context.Context) (*sdk.DeploymentStatus, error) {
	// The SDK client refuses redirects and applies the same rule to the URL
	// as every other call.
	sc, err := sdk.New(c.BaseURL, c.sdkOptions()...)
	if err != nil {
		return nil, err
	}
	st, err := sc.DeploymentStatus(ctx)
	if err != nil {
		return nil, fmt.Errorf("scan api GET /v1/status: %w", err)
	}
	if st.Version == "" || st.DefaultProfile == "" || st.State == "" || st.FlowStore == "" {
		return nil, errors.New("scan api GET /v1/status: the answer is not a guard's status")
	}
	return st, nil
}

// ErrNotFound wraps a 404: the server does not serve the route (for
// example a store without alert rules) or the object does not exist.
var ErrNotFound = errors.New("not found")

// AlertRule is an alert rule and when it last fired (GET /v1/alerts).
type AlertRule struct {
	Name      string    `json:"name"`
	View      string    `json:"view"`
	Query     string    `json:"query"`
	Threshold int       `json:"threshold"`
	Window    string    `json:"window"`
	Cooldown  string    `json:"cooldown"`
	Severity  string    `json:"severity"`
	Channels  []string  `json:"channels"`
	LastFired time.Time `json:"last_fired"`
}

// Alerts lists the store's alert rules (ADR-0030).
func (c *Client) Alerts(ctx context.Context) ([]AlertRule, error) {
	var out struct {
		Rules []AlertRule `json:"rules"`
	}
	err := c.do(ctx, http.MethodGet, "/v1/alerts", nil, &out)
	return out.Rules, err
}

// Suppression is one alert suppression (GET /v1/suppressions).
type Suppression struct {
	domain.Suppression
	Active bool
}

// Suppressions lists every suppression, active or expired (ADR-0030).
func (c *Client) Suppressions(ctx context.Context) ([]Suppression, error) {
	var out struct {
		Suppressions []struct {
			ID         string    `json:"id"`
			Collection string    `json:"collection"`
			Query      string    `json:"query"`
			Reason     string    `json:"reason"`
			By         string    `json:"by"`
			Created    time.Time `json:"created"`
			Expires    time.Time `json:"expires"`
			Active     bool      `json:"active"`
		} `json:"suppressions"`
	}
	if err := c.do(ctx, http.MethodGet, "/v1/suppressions", nil, &out); err != nil {
		return nil, err
	}
	ss := make([]Suppression, 0, len(out.Suppressions))
	for _, x := range out.Suppressions {
		ss = append(ss, Suppression{Suppression: domain.Suppression{ID: x.ID, Collection: x.Collection, Query: x.Query, Reason: x.Reason,
			By: x.By, Created: x.Created, Expires: x.Expires}, Active: x.Active})
	}
	return ss, nil
}

// Search is one search request (GET /v1/export, /v1/facets).
type Search struct {
	Collection string // findings or decisions
	Query      string // the ADR-0028 grammar
	View       string // a saved view name (catalog/views.yaml)
	Format     string // export: csv, json, ocsf, sarif
	Columns    []string
	Limit      int
}

func (s Search) values() url.Values {
	v := url.Values{"collection": {s.Collection}}
	set := func(k, x string) {
		if x != "" {
			v.Set(k, x)
		}
	}
	set("q", s.Query)
	set("view", s.View)
	set("format", s.Format)
	set("columns", strings.Join(s.Columns, ","))
	if s.Limit > 0 {
		v.Set("limit", strconv.Itoa(s.Limit))
	}
	return v
}

// Export returns the matching records rendered by the server's presenters,
// and their content type.
func (c *Client) Export(ctx context.Context, s Search) ([]byte, string, error) {
	b, code, ctype, err := c.raw(ctx, http.MethodGet, "/v1/export?"+s.values().Encode(), nil, nil, 64<<20)
	if err != nil {
		return nil, "", err
	}
	if code >= 300 {
		return nil, "", apiError(http.MethodGet, "/v1/export", code, b)
	}
	return b, ctype, nil
}

// Facets returns the top values of fields over the matching records.
func (c *Client) Facets(ctx context.Context, s Search, fields []string, top int) (map[string][]domain.FacetCount, error) {
	v := s.values()
	v.Set("fields", strings.Join(fields, ","))
	if top > 0 {
		v.Set("top", strconv.Itoa(top))
	}
	var out struct {
		Facets map[string][]domain.FacetCount `json:"facets"`
	}
	err := c.do(ctx, http.MethodGet, "/v1/facets?"+v.Encode(), nil, &out)
	return out.Facets, err
}

// Activity returns one agent's timeline (ADR-0029), newest first: decisions
// and the findings of the same requests, as the server renders them.
func (c *Client) Activity(ctx context.Context, agent, session, since string) ([]map[string]any, error) {
	v := url.Values{"agent": {agent}}
	if session != "" {
		v.Set("session", session)
	}
	if since != "" {
		v.Set("since", since)
	}
	var out struct {
		Items []map[string]any `json:"items"`
	}
	err := c.do(ctx, http.MethodGet, "/v1/activity?"+v.Encode(), nil, &out)
	return out.Items, err
}

// Raw sends a request and returns the response body and status (CLI output).
func (c *Client) Raw(ctx context.Context, method, path string, body []byte, header http.Header) ([]byte, int, error) {
	return c.RawLimit(ctx, method, path, body, header, 4<<20)
}

// RawLimit is Raw for an answer of up to max bytes (an export). A longer
// answer is an error, never a cut one.
func (c *Client) RawLimit(ctx context.Context, method, path string, body []byte, header http.Header, max int64) ([]byte, int, error) {
	b, code, _, err := c.raw(ctx, method, path, body, header, max)
	return b, code, err
}

func (c *Client) raw(ctx context.Context, method, path string, body []byte, header http.Header, max int64) ([]byte, int, string, error) {
	base, err := c.base()
	if err != nil {
		return nil, 0, "", err
	}
	req, err := http.NewRequestWithContext(ctx, method, base+path, bytes.NewReader(body))
	if err != nil {
		// The error of net/http would echo the URL.
		return nil, 0, "", errors.New("scan api: the request URL is not valid")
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
	hc := http.Client{Timeout: 10 * time.Second}
	if c.HTTP != nil {
		hc = *c.HTTP
	}
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := hc.Do(req)
	if err != nil {
		return nil, 0, "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
	if err != nil {
		return nil, 0, "", fmt.Errorf("scan api %s: reading the answer: %w", method, err)
	}
	if int64(len(b)) > max {
		return nil, 0, "", fmt.Errorf("scan api %s: the answer is larger than %d bytes", method, max)
	}
	return b, resp.StatusCode, resp.Header.Get("Content-Type"), nil
}

func apiError(method, path string, code int, b []byte) error {
	var e struct {
		Error string `json:"error"`
	}
	_ = json.Unmarshal(b, &e)
	if e.Error == "" {
		e.Error = http.StatusText(code)
	}
	if code == http.StatusNotFound {
		return fmt.Errorf("scan api %s %s: %d %s: %w", method, path, code, e.Error, ErrNotFound)
	}
	return fmt.Errorf("scan api %s %s: %d %s", method, path, code, e.Error)
}

func (c *Client) do(ctx context.Context, method, path string, body []byte, out any) error {
	b, code, err := c.Raw(ctx, method, path, body, nil)
	if err != nil {
		return err
	}
	if code >= 300 {
		p, _, _ := strings.Cut(path, "?")
		return apiError(method, p, code, b)
	}
	return json.Unmarshal(b, out)
}
