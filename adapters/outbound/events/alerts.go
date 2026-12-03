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
	// Phase 11.3 (ADR-0037): chat, on-call and ticketing.
	ChannelTeams      = "teams"      // Microsoft Teams workflow webhook (Adaptive Card)
	ChannelOpsgenie   = "opsgenie"   // Opsgenie Alerts API (GenieKey in RoutingKey)
	ChannelJira       = "jira"       // Jira issue (REST v2); auth in Headers
	ChannelGitHub     = "github"     // GitHub issue in Repo; token in Headers
	ChannelServiceNow = "servicenow" // ServiceNow incident (Table API); auth in Headers
)

// AlertChannel is one configured destination. URL and RoutingKey are
// secrets in practice (Slack and PagerDuty URLs and keys grant posting):
// supply them from a Secret, never log them.
type AlertChannel struct {
	Type       string
	URL        string
	RoutingKey string            // PagerDuty integration key, Opsgenie API key
	Headers    map[string]string // e.g. Authorization for a webhook, Jira, GitHub or ServiceNow
	// Ticketing: the Jira project key and issue type, the GitHub owner/repo,
	// and labels for both.
	Project, IssueType, Repo string
	Labels                   []string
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
		if ch.URL == "" && defaultURL(ch) == "" {
			return fmt.Errorf("alert channel %s: url is required", name)
		}
		switch ch.Type {
		case ChannelWebhook, ChannelSlack, ChannelCloudEvents, ChannelTeams, ChannelServiceNow:
		case ChannelPagerDuty, ChannelOpsgenie:
			if ch.RoutingKey == "" {
				return fmt.Errorf("alert channel %s: routingKey is required", name)
			}
		case ChannelJira:
			if ch.Project == "" {
				return fmt.Errorf("alert channel %s: project is required", name)
			}
		case ChannelGitHub:
			if strings.Count(ch.Repo, "/") != 1 {
				return fmt.Errorf("alert channel %s: repo must be owner/name", name)
			}
		default:
			return fmt.Errorf("alert channel %s: unknown type %q", name, ch.Type)
		}
	}
	return nil
}

// pagerDutyURL is the Events API v2 endpoint when a channel sets no URL.
const pagerDutyURL = "https://events.pagerduty.com/v2/enqueue"

// defaultURL is a channel's endpoint when it sets none ("" = required).
func defaultURL(ch AlertChannel) string {
	switch ch.Type {
	case ChannelPagerDuty:
		return pagerDutyURL
	case ChannelOpsgenie:
		return "https://api.opsgenie.com/v2/alerts"
	case ChannelGitHub:
		return "https://api.github.com/repos/" + ch.Repo + "/issues"
	}
	return ""
}

// endpoint is where a channel posts: Jira and ServiceNow take the site's
// base URL and add their API path.
func endpoint(ch AlertChannel) string {
	if ch.URL == "" {
		return defaultURL(ch)
	}
	base := strings.TrimRight(ch.URL, "/")
	switch ch.Type {
	case ChannelJira:
		if !strings.Contains(base, "/rest/api/") {
			return base + "/rest/api/2/issue"
		}
	case ChannelServiceNow:
		if !strings.Contains(base, "/api/now/") {
			return base + "/api/now/table/incident"
		}
	}
	return ch.URL
}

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
	headers := ch.Headers
	if ch.Type == ChannelOpsgenie {
		headers = map[string]string{"Authorization": "GenieKey " + ch.RoutingKey}
		for k, v := range ch.Headers {
			headers[k] = v
		}
	}
	c := &CloudEvents{Sink: endpoint(ch), Headers: headers, Client: n.Client}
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
	case ChannelTeams:
		facts := []map[string]string{{"title": "Rule", "value": a.Rule}, {"title": "Count", "value": strconv.Itoa(a.Count) + " " + a.Collection},
			{"title": "Query", "value": a.Query}, {"title": "Dedup key", "value": a.DedupKey}}
		card := map[string]any{"type": "AdaptiveCard", "version": "1.4", "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
			"body": []any{map[string]any{"type": "TextBlock", "weight": "Bolder", "wrap": true, "text": "Cigua alert: " + a.Rule},
				map[string]any{"type": "FactSet", "facts": facts}}}
		if a.Link != "" {
			card["actions"] = []any{map[string]any{"type": "Action.OpenUrl", "title": "Open in Cigua", "url": a.Link}}
		}
		b, err := json.Marshal(map[string]any{"type": "message", "attachments": []any{
			map[string]any{"contentType": "application/vnd.microsoft.card.adaptive", "content": card}}})
		return b, jsonType, err
	case ChannelOpsgenie:
		msg := alertTitle(a)
		if len(msg) > 130 {
			msg = msg[:130]
		}
		b, err := json.Marshal(map[string]any{"message": msg, "alias": a.DedupKey, "description": alertSummary(a),
			"priority": opsgeniePriority(a.Severity), "source": orDefault(source, "cigua"), "tags": append([]string{"cigua"}, ch.Labels...),
			"details": map[string]string{"rule": a.Rule, "count": strconv.Itoa(a.Count), "query": a.Query, "link": a.Link}})
		return b, jsonType, err
	case ChannelJira:
		b, err := json.Marshal(map[string]any{"fields": map[string]any{"project": map[string]string{"key": ch.Project},
			"issuetype": map[string]string{"name": orDefault(ch.IssueType, "Task")}, "summary": alertTitle(a),
			"description": alertSummary(a) + "\n\nDedup key: " + a.DedupKey, "labels": append([]string{"cigua"}, ch.Labels...)}})
		return b, jsonType, err
	case ChannelGitHub:
		b, err := json.Marshal(map[string]any{"title": alertTitle(a), "labels": append([]string{"cigua"}, ch.Labels...),
			"body": alertSummary(a) + "\n\nDedup key: `" + a.DedupKey + "`"})
		return b, jsonType, err
	case ChannelServiceNow:
		u := servicenowUrgency(a.Severity)
		b, err := json.Marshal(map[string]any{"short_description": alertTitle(a), "description": alertSummary(a),
			"urgency": u, "impact": u, "correlation_id": a.DedupKey, "correlation_display": "Cigua"})
		return b, jsonType, err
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

// alertTitle is a one-line ticket title.
func alertTitle(a domain.Alert) string {
	return "Cigua alert " + a.Rule + ": " + strconv.Itoa(a.Count) + " " + a.Collection
}

func opsgeniePriority(s domain.Severity) string {
	switch {
	case s >= domain.SeverityCritical:
		return "P1"
	case s >= domain.SeverityHigh:
		return "P2"
	case s >= domain.SeverityMedium:
		return "P3"
	}
	return "P4"
}

// servicenowUrgency maps severity onto ServiceNow's 1 (high) to 3 (low).
func servicenowUrgency(s domain.Severity) string {
	switch {
	case s >= domain.SeverityHigh:
		return "1"
	case s >= domain.SeverityMedium:
		return "2"
	}
	return "3"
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
