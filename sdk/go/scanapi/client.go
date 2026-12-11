// Package scanapi is the Go client of the Cigua Scan API.
//
// The types and one method per operation are generated from api/openapi.yaml
// (zz_generated.go, `make sdk`); this file is the transport they share. It
// uses the standard library only.
//
//	c, err := scanapi.New("https://cigua-guard.example", scanapi.WithAPIKey(os.Getenv("CIGUA_API_KEY")))
//	v, err := c.Scan(ctx, scanapi.ScanRequest{Content: "user text"})
//	if err != nil || v.Action == scanapi.ActionBlock { ... }
//
// The client fails closed. A call that gets no verdict returns an
// *UnavailableError (an outage: network error, timeout, HTTP 408, 429 or 5xx,
// or a reply that is not a verdict) or a *RefusedError (the guard refused the
// request: 401, 403, another 4xx, a redirect, or 501). WithFailOpen turns an
// outage of a verdict operation into an allow verdict; it never turns a
// refusal into one, so a misconfigured client does not run unguarded.
package scanapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// DefaultTimeout bounds one call unless WithTimeout or WithHTTPClient is given.
const DefaultTimeout = 5 * time.Second

// maxReply bounds a reply the client reads (an export can be large).
const maxReply = 256 << 20

// Client calls one Scan API. It is safe for concurrent use.
type Client struct {
	base     string
	apiKey   string
	approver string
	failOpen bool
	insecure bool
	session  Session
	hc       *http.Client
}

// Option configures a Client.
type Option func(*Client)

// WithAPIKey sends key as the bearer token.
func WithAPIKey(key string) Option { return func(c *Client) { c.apiKey = key } }

// WithApprover names the approver on an API that has no keys configured
// (loopback). An API with keys ignores it: the approver is the key's name.
func WithApprover(name string) Option { return func(c *Client) { c.approver = name } }

// WithFailOpen makes Scan, ScanMessage and ToolCall return an allow verdict,
// with the cause in Reasons, when the guard is unavailable. Match the
// profile's failure mode. A refused request is an error all the same.
func WithFailOpen() Option { return func(c *Client) { c.failOpen = true } }

// WithTimeout bounds one call (default DefaultTimeout).
func WithTimeout(d time.Duration) Option { return func(c *Client) { c.hc.Timeout = d } }

// WithHTTPClient uses a copy of hc (its transport, timeout and cookie jar).
// Redirects are not followed whatever hc says.
func WithHTTPClient(hc *http.Client) Option {
	return func(c *Client) {
		cp := *hc
		c.hc = &cp
	}
}

// WithSession sends the session headers of s (Session.Headers) on every
// request: with s.Signer, a claim for s.Agent and s.ID signed for that
// request, which the guard verifies with the key the agent's AgentPolicy
// names in sessionKeys (ADR-0044). New refuses a session the guard would
// refuse.
func WithSession(s Session) Option { return func(c *Client) { c.session = s } }

// WithInsecureHTTP allows http to a host that is not loopback. The API key
// and the content then cross the network in clear text: use it only where
// the network encrypts for you (a service mesh with mTLS).
func WithInsecureHTTP() Option { return func(c *Client) { c.insecure = true } }

// New returns a client for the API at baseURL. The URL must be https, or
// http to a loopback host.
func New(baseURL string, opts ...Option) (*Client, error) {
	c := &Client{hc: &http.Client{Timeout: DefaultTimeout}}
	for _, o := range opts {
		o(c)
	}
	u, err := url.Parse(baseURL)
	if err != nil || u.Host == "" {
		// The URL is not echoed: it may hold a credential.
		return nil, errors.New("scanapi: the base URL is not a valid absolute URL")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("scanapi: the base URL must not carry credentials, a query or a fragment")
	}
	switch {
	case u.Scheme == "https":
	case u.Scheme == "http" && (c.insecure || isLoopback(u.Hostname())):
	case u.Scheme == "http":
		return nil, fmt.Errorf("scanapi: http is only allowed to loopback, use https for %s", u.Host)
	default:
		return nil, errors.New("scanapi: the base URL must be https (or http to loopback)")
	}
	if c.session.Signer != nil && c.session.ID == "" {
		return nil, errors.New("scanapi: a session signer needs the session id")
	}
	if _, err := c.session.Headers(); err != nil {
		return nil, err
	}
	c.base = strings.TrimRight(u.String(), "/")
	c.hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return c, nil
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// UnavailableError is an outage: the guard gave no usable reply.
type UnavailableError struct {
	Reason string
}

func (e *UnavailableError) Error() string { return "cigua unavailable: " + e.Reason }

// RefusedError is a request the guard refused. Retrying the same request
// cannot help, except for the statuses an operation documents (409, 410).
type RefusedError struct {
	Status int
	// Detail is the guard's error text.
	Detail string
}

func (e *RefusedError) Error() string {
	return fmt.Sprintf("the guard refused the request (HTTP %d): %s", e.Status, e.Detail)
}

// transient reports an availability failure: 408, 429 and 5xx, except 501
// (a feature the guard does not have).
func transient(status int) bool {
	return status == http.StatusRequestTimeout || status == http.StatusTooManyRequests ||
		(status >= 500 && status != http.StatusNotImplemented)
}

// call is one request of a generated method.
type call struct {
	method, path string
	query        url.Values
	body         any // nil: no request body
	// raw replies are returned as bytes (text, CSV, JSON lines).
	raw bool
}

// verdict is implemented by the generated reply types that are security
// decisions (x-cigua-verdict in the spec).
type verdict interface {
	checkVerdict() error
	failOpen(reason string)
}

// do sends the call and decodes a 2xx reply into out (*T, or *[]byte for raw).
func (c *Client) do(ctx context.Context, in call, out any) error {
	target := c.base + in.path
	if len(in.query) > 0 {
		target += "?" + in.query.Encode()
	}
	var body io.Reader
	if in.body != nil {
		b, err := json.Marshal(in.body)
		if err != nil {
			return fmt.Errorf("scanapi: encode the request: %w", err)
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, in.method, target, body)
	if err != nil {
		return errors.New("scanapi: the request URL is not valid")
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+c.apiKey)
	}
	if c.approver != "" {
		req.Header.Set(approverHeader, c.approver)
	}
	sh, err := c.session.Headers()
	if err != nil {
		return err // New checked the same session
	}
	for k, v := range sh {
		req.Header[k] = v
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		if errors.Is(err, context.Canceled) {
			return err // the caller gave up: not an outage, never allow
		}
		return c.unavailable(out, err.Error())
	}
	defer func() { _ = resp.Body.Close() }()
	reply, err := io.ReadAll(io.LimitReader(resp.Body, maxReply+1))
	if err != nil {
		if errors.Is(err, context.Canceled) {
			return err
		}
		return c.unavailable(out, "reading the reply: "+err.Error())
	}
	if len(reply) > maxReply {
		return c.unavailable(out, "the reply is too large")
	}
	switch {
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
	case transient(resp.StatusCode):
		return c.unavailable(out, fmt.Sprintf("HTTP %d %s", resp.StatusCode, http.StatusText(resp.StatusCode)))
	default: // 3xx (redirects are not followed), 4xx, 501
		return &RefusedError{Status: resp.StatusCode, Detail: c.scrub(detail(resp.StatusCode, reply))}
	}
	if in.raw {
		*(out.(*[]byte)) = reply
		return nil
	}
	if err := json.Unmarshal(reply, out); err != nil {
		return c.unavailable(out, "the reply is not the JSON this operation returns")
	}
	if v, ok := out.(verdict); ok {
		// A reply without a known action is not a verdict: never allow.
		if err := v.checkVerdict(); err != nil {
			return c.unavailable(out, err.Error())
		}
	}
	return nil
}

// unavailable is the outage path: an allow verdict when the client fails
// open and the operation returns a verdict, an *UnavailableError otherwise.
func (c *Client) unavailable(out any, reason string) error {
	reason = c.scrub(reason)
	if v, ok := out.(verdict); ok && c.failOpen {
		v.failOpen("cigua unavailable (fail open): " + reason)
		return nil
	}
	return &UnavailableError{Reason: reason}
}

// scrub keeps the API key out of error text, wherever it came from.
func (c *Client) scrub(s string) string {
	if c.apiKey == "" {
		return s
	}
	return strings.ReplaceAll(s, c.apiKey, "[redacted]")
}

// detail is the guard's error text, bounded.
func detail(status int, reply []byte) string {
	var e struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(reply, &e) != nil || e.Error == "" {
		return http.StatusText(status)
	}
	if len(e.Error) > 200 {
		return e.Error[:200]
	}
	return e.Error
}

// Passes reports whether the content may go on unchanged (allow, flag). A
// redact verdict does not pass: use Redacted, or block.
func (v *Verdict) Passes() bool { return v.Action == ActionAllow || v.Action == ActionFlag }
