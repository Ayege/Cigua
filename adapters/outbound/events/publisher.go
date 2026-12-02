// Package events publishes findings as CloudEvents 1.0 (structured mode) with
// OCSF data: to a Knative Broker (K_SINK), an OTel Collector / SIEM HTTP
// receiver, or a SOAR webhook.
package events

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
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

func (c *CloudEvents) client() *http.Client {
	if c.Client != nil {
		return c.Client
	}
	return &http.Client{Timeout: 10 * time.Second}
}

const contentTypeCE = "application/cloudevents+json; charset=utf-8"

// post sends b to the sink, retrying network errors, 5xx and 429 with backoff.
func (c *CloudEvents) post(ctx context.Context, cl *http.Client, b []byte, contentType string) error {
	retries := c.Retries
	if retries <= 0 {
		retries = 3
	}
	var last error
	for i := 0; i < retries; i++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.Sink, bytes.NewReader(b))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", contentType)
		for k, v := range c.Headers {
			req.Header.Set(k, v)
		}
		resp, err := cl.Do(req)
		if err == nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode < 300 {
				return nil
			}
			last = fmt.Errorf("sink returned HTTP %d", resp.StatusCode)
			if resp.StatusCode < 500 && resp.StatusCode != http.StatusTooManyRequests {
				return last
			}
		} else {
			last = err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Duration(200*(1<<i)) * time.Millisecond):
		}
	}
	return last
}
