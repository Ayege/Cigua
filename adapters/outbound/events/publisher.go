// Package events publishes findings as CloudEvents 1.0 (structured mode) with
// OCSF data: to a Knative Broker (K_SINK), an OTel Collector / SIEM HTTP
// receiver, or a SOAR webhook.
package events

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/ayege/cigua/adapters/present/ocsf"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

// CloudEvents is a FindingPublisher posting one CloudEvent per finding.
type CloudEvents struct {
	Sink    string // e.g. http://broker-ingress.knative-eventing.svc/cigua/default
	Source  string // e.g. cigua/guard
	Catalog *domain.Catalog
	Product ocsf.Product
	Headers map[string]string // e.g. Authorization for a SIEM endpoint
	Client  *http.Client
	Retries int

	// create: the receiver does not deduplicate (a ticket or a chat
	// message), so a POST is repeated within one call only when it was
	// certainly not processed. The ticket channels look the ticket up
	// before each call.
	create bool
	sleep  func(context.Context, time.Duration) error // tests; default sleepCtx
}

var _ ports.FindingPublisher = (*CloudEvents)(nil)

// Publish implements ports.FindingPublisher.
func (c *CloudEvents) Publish(ctx context.Context, fs ...domain.Finding) error {
	cl := c.client()
	for _, f := range fs {
		ev := ocsf.FindingEvent(f, c.Catalog, c.Product, c.Source)
		b, err := json.Marshal(ev)
		if err != nil {
			return err
		}
		if err := c.post(ctx, cl, b, contentTypeCE); err != nil {
			return fmt.Errorf("publish finding %s: %w", f.ID, err)
		}
	}
	return nil
}

// PublishDecisions implements ports.DecisionPublisher: one CloudEvent per
// decision, to the same sink.
func (c *CloudEvents) PublishDecisions(ctx context.Context, es ...domain.DecisionEvent) error {
	cl := c.client()
	for _, e := range es {
		b, err := json.Marshal(ocsf.CloudEvent(e.ID, c.Source, ocsf.TypeDecision, e.Time, e))
		if err != nil {
			return err
		}
		if err := c.post(ctx, cl, b, contentTypeCE); err != nil {
			return fmt.Errorf("publish decision %s: %w", e.ID, err)
		}
	}
	return nil
}

var _ ports.DecisionPublisher = (*CloudEvents)(nil)

// Validate checks the sink before anything is sent: an http or https URL
// with a host, valid headers, and no Authorization header next to user info
// in the URL (the client would drop the URL's credentials). The error never
// shows the URL or a header value.
func (c *CloudEvents) Validate() error {
	u, err := url.Parse(c.Sink)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return errors.New("the sink must be an http or https URL with a host")
	}
	if err := checkHeaders(c.Headers); err != nil {
		return err
	}
	if u.User != nil {
		for h := range c.Headers {
			if strings.EqualFold(h, "Authorization") {
				return errors.New("the sink URL has user info and an Authorization header is set: remove the credentials from the URL")
			}
		}
	}
	return nil
}

// defaultTimeout bounds one request of a publisher without its own client.
const defaultTimeout = 10 * time.Second

// TLSClient is the default client with its own TLS settings, e.g. the CA
// of a sink that has a private one.
func TLSClient(cfg *tls.Config) *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = cfg
	return &http.Client{Timeout: defaultTimeout, Transport: tr}
}

// client is the configured client (default: a 10 s timeout) that does not
// follow redirects: a POST redirected to a login page is not a delivery.
func (c *CloudEvents) client() *http.Client {
	cl := http.Client{Timeout: defaultTimeout}
	if c.Client != nil {
		cl = *c.Client
	}
	if cl.CheckRedirect == nil {
		cl.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	}
	return &cl
}

const (
	contentTypeCE = "application/cloudevents+json; charset=utf-8"
	retryBackoff  = 200 * time.Millisecond
	// maxRetryWait is the longest one call waits between attempts; a longer
	// Retry-After goes back to the caller.
	maxRetryWait = 10 * time.Second
	// maxReply bounds a reply that is read (a ticket lookup).
	maxReply = 1 << 20
)

// postError is a failed request and what a caller needs to retry it safely.
type postError struct {
	err    error
	retry  bool          // another attempt may succeed
	after  time.Duration // the wait the receiver asked for (0: none)
	status int           // the HTTP status (0: no reply)
}

func (e *postError) Error() string { return e.err.Error() }
func (e *postError) Unwrap() error { return e.err }

// post sends b to the sink (see send).
func (c *CloudEvents) post(ctx context.Context, cl *http.Client, b []byte, contentType string) error {
	return c.send(ctx, cl, http.MethodPost, c.Sink, b, contentType, nil)
}

// send makes a request to target, with up to Retries attempts (default 3).
// Only 2xx is success; read, if set, reads the 2xx reply (at most maxReply
// bytes) and its header. Network errors, 5xx and rate-limit replies are
// retried with backoff, at least the Retry-After the receiver gave; a create
// is retried only when it was certainly not processed. The waits end with
// ctx and none follows the last attempt.
func (c *CloudEvents) send(ctx context.Context, cl *http.Client, method, target string, b []byte, contentType string, read func(io.Reader, http.Header) error) error {
	retries := c.Retries
	if retries <= 0 {
		retries = 3
	}
	sleep := c.sleep
	if sleep == nil {
		sleep = sleepCtx
	}
	for i := 0; ; i++ {
		pe := c.attempt(ctx, cl, method, target, b, contentType, read)
		if pe == nil {
			return nil
		}
		wait := max(min(retryBackoff<<min(i, 10), maxRetryWait), pe.after)
		if !pe.retry || i == retries-1 || wait > maxRetryWait {
			return pe
		}
		if dl, ok := ctx.Deadline(); ok && time.Until(dl) < wait {
			return pe
		}
		if sleep(ctx, wait) != nil {
			return pe
		}
	}
}

// attempt is one request (nil: done). Only a POST can be a create.
func (c *CloudEvents) attempt(ctx context.Context, cl *http.Client, method, target string, b []byte, contentType string, read func(io.Reader, http.Header) error) *postError {
	var body io.Reader
	if b != nil {
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, target, body)
	if err != nil {
		return &postError{err: errors.New("the sink URL is not valid")} // the parse error would quote it
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if read != nil {
		req.Header.Set("Accept", "application/json")
	}
	for k, v := range c.Headers {
		req.Header.Set(k, v)
	}
	create := c.create && method == http.MethodPost
	resp, err := cl.Do(req)
	if err != nil {
		return &postError{err: transportErr(method, req.URL.Host, err), retry: !create || notSent(err)}
	}
	defer func() {
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}()
	code := resp.StatusCode
	pe := &postError{err: fmt.Errorf("sink %s returned HTTP %d", req.URL.Host, code), status: code}
	switch {
	case code >= 200 && code < 300:
		if read == nil {
			return nil
		}
		if err := read(io.LimitReader(resp.Body, maxReply), resp.Header); err != nil {
			pe.err = fmt.Errorf("sink %s: the reply cannot be read: %w", req.URL.Host, err)
			return pe
		}
		return nil
	case rateLimited(resp):
		pe.retry, pe.after = true, retryAfter(resp.Header, time.Now())
	case code >= 500:
		pe.retry, pe.after = !create, retryAfter(resp.Header, time.Now())
	case code >= 300 && code < 400:
		pe.err = fmt.Errorf("sink %s returned HTTP %d: redirects are not followed", req.URL.Host, code)
	}
	return pe
}

// notSent reports whether the request certainly never reached the receiver:
// no connection was made, or its certificate was refused.
func notSent(err error) bool {
	var op *net.OpError
	var cert *tls.CertificateVerificationError
	return errors.As(err, &op) && op.Op == "dial" || errors.As(err, &cert)
}

// rateLimited reports a rate-limit reply: 429, or the 403 GitHub sends with
// Retry-After or an exhausted X-RateLimit-Remaining.
func rateLimited(resp *http.Response) bool {
	if resp.StatusCode == http.StatusTooManyRequests {
		return true
	}
	return resp.StatusCode == http.StatusForbidden &&
		(resp.Header.Get("Retry-After") != "" || resp.Header.Get("X-RateLimit-Remaining") == "0")
}

// retryAfter is the wait a reply asks for: Retry-After in seconds or as a
// date, else the reset time of an exhausted rate limit (0: none given).
func retryAfter(h http.Header, now time.Time) time.Duration {
	var d time.Duration
	if v := h.Get("Retry-After"); v != "" {
		if secs, err := strconv.ParseInt(v, 10, 32); err == nil {
			d = time.Duration(secs) * time.Second
		} else if at, err := http.ParseTime(v); err == nil {
			d = at.Sub(now)
		}
	} else if h.Get("X-RateLimit-Remaining") == "0" {
		if secs, err := strconv.ParseInt(h.Get("X-RateLimit-Reset"), 10, 64); err == nil {
			d = time.Unix(secs, 0).Sub(now)
		}
	}
	return max(d, 0)
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// transportErr names the host only: a sink URL can carry a secret in its
// path, query or user info, and the client's error prints all of it.
func transportErr(method, host string, err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		err = ue.Err
	}
	return fmt.Errorf("%s %s: %w", method, host, err)
}
