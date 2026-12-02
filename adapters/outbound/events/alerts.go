package events

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/ayege/cigua/adapters/present/ocsf"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

// Alert channel types (ADR-0030).
const (
	ChannelWebhook     = "webhook"     // the alert as JSON
	ChannelSlack       = "slack"       // Slack incoming webhook
	ChannelPagerDuty   = "pagerduty"   // PagerDuty Events API v2
	ChannelCloudEvents = "cloudevents" // a CloudEvent to a Knative broker or any receiver
)

// AlertChannel is one configured destination. URL and RoutingKey are
// secrets in practice (Slack and PagerDuty URLs and keys grant posting):
// supply them from a Secret, never log them.
type AlertChannel struct {
	Type       string
	URL        string
	RoutingKey string            // PagerDuty integration key
	Headers    map[string]string // e.g. Authorization for a webhook
}

// AlertChannels delivers alerts by channel name. It implements
// ports.AlertNotifier.
type AlertChannels struct {
	Channels map[string]AlertChannel
	Source   string // CloudEvents source, e.g. cigua/store
	Client   *http.Client
}

var _ ports.AlertNotifier = (*AlertChannels)(nil)

// Validate checks every channel's type and required settings.
func (n *AlertChannels) Validate() error {
	for name, ch := range n.Channels {
		if ch.URL == "" && ch.Type != ChannelPagerDuty {
			return fmt.Errorf("alert channel %s: url is required", name)
		}
		switch ch.Type {
		case ChannelWebhook, ChannelSlack, ChannelCloudEvents:
		case ChannelPagerDuty:
			if ch.RoutingKey == "" {
				return fmt.Errorf("alert channel %s: routingKey is required", name)
			}
		default:
			return fmt.Errorf("alert channel %s: unknown type %q", name, ch.Type)
		}
	}
	return nil
}

// pagerDutyURL is the Events API v2 endpoint when a channel sets no URL.
const pagerDutyURL = "https://events.pagerduty.com/v2/enqueue"

// Notify implements ports.AlertNotifier.
func (n *AlertChannels) Notify(ctx context.Context, name string, a domain.Alert) error {
	ch, ok := n.Channels[name]
	if !ok {
		return fmt.Errorf("unknown alert channel %q", name)
	}
	body, contentType, err := alertBody(ch, a, n.Source)
	if err != nil {
		return err
	}
	url := ch.URL
	if url == "" && ch.Type == ChannelPagerDuty {
		url = pagerDutyURL
	}
	c := &CloudEvents{Sink: url, Headers: ch.Headers, Client: n.Client}
	return c.post(ctx, c.client(), body, contentType)
}

func alertBody(ch AlertChannel, a domain.Alert, source string) ([]byte, string, error) {
	const jsonType = "application/json"
	switch ch.Type {
	case ChannelSlack:
		b, err := json.Marshal(map[string]string{"text": alertSummary(a)})
		return b, jsonType, err
	case ChannelPagerDuty:
		b, err := json.Marshal(map[string]any{
			"routing_key": ch.RoutingKey, "event_action": "trigger", "dedup_key": a.DedupKey,
			"payload": map[string]any{"summary": alertSummary(a), "source": orDefault(source, "cigua"), "severity": pagerDutySeverity(a.Severity),
				"custom_details": alertJSON(a)},
			"links": links(a),
		})
		return b, jsonType, err
	case ChannelCloudEvents:
		b, err := json.Marshal(ocsf.CloudEvent(a.DedupKey, orDefault(source, "cigua"), ocsf.TypeAlertFired, a.Until, alertJSON(a)))
		return b, contentTypeCE, err
	default:
		b, err := json.Marshal(alertJSON(a))
		return b, jsonType, err
	}
}

// alertJSON is the alert's wire form: counts and the query, no content.
func alertJSON(a domain.Alert) map[string]any {
	m := map[string]any{"rule": a.Rule, "count": a.Count, "suppressed": a.Suppressed, "collection": a.Collection,
		"query": a.Query, "since": a.Since.UTC(), "until": a.Until.UTC(), "dedup_key": a.DedupKey}
	if a.Severity > 0 {
		m["severity"] = a.Severity.String()
	}
	if a.Link != "" {
		m["link"] = a.Link
	}
	return m
}

func alertSummary(a domain.Alert) string {
	var b strings.Builder
	b.WriteString("Cigua alert " + a.Rule + ": " + strconv.Itoa(a.Count) + " " + a.Collection + " since " + a.Since.UTC().Format("15:04 UTC"))
	if a.Suppressed > 0 {
		b.WriteString(" (" + strconv.Itoa(a.Suppressed) + " suppressed)")
	}
	b.WriteString(". Query: " + a.Query)
	if a.Link != "" {
		b.WriteString(" " + a.Link)
	}
	return b.String()
}

func pagerDutySeverity(s domain.Severity) string {
	switch {
	case s >= domain.SeverityCritical:
		return "critical"
	case s >= domain.SeverityHigh:
		return "error"
	case s >= domain.SeverityMedium:
		return "warning"
	}
	return "info"
}

func links(a domain.Alert) []map[string]string {
	if a.Link == "" {
		return nil
	}
	return []map[string]string{{"href": a.Link, "text": "Matching " + a.Collection}}
}

func orDefault(s, d string) string {
	if s == "" {
		return d
	}
	return s
}
