package events

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"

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
	// Timeout bounds one notification, retries included (default 15 s).
	Timeout time.Duration

	sleep func(context.Context, time.Duration) error // tests
}

// notifyTimeout is the default bound of one notification.
const notifyTimeout = 15 * time.Second

var _ ports.AlertNotifier = (*AlertChannels)(nil)

// Validate checks every channel (see Check).
func (n *AlertChannels) Validate() error {
	for _, name := range slices.Sorted(maps.Keys(n.Channels)) {
		if err := n.Check(name); err != nil {
			return err
		}
	}
	return nil
}

// Check checks one channel's type and settings before anything is sent. Its
// error names the channel and never a URL, a key or a header value.
func (n *AlertChannels) Check(name string) error {
	ch, ok := n.Channels[name]
	if !ok {
		return fmt.Errorf("unknown alert channel %q", name)
	}
	if err := checkChannel(ch); err != nil {
		return fmt.Errorf("alert channel %s: %w", name, err)
	}
	return nil
}

// repoPattern is a GitHub owner/name: nothing that could leave the path.
var repoPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9._-]{1,100}$`)

func checkChannel(ch AlertChannel) error {
	switch ch.Type {
	case ChannelWebhook, ChannelSlack, ChannelCloudEvents, ChannelTeams, ChannelServiceNow:
	case ChannelPagerDuty, ChannelOpsgenie:
		if ch.RoutingKey == "" {
			return errors.New("routingKey is required")
		}
		if hasControl(ch.RoutingKey, false) {
			return errors.New("routingKey has a control character (a trailing newline?)")
		}
	case ChannelJira:
		if ch.Project == "" {
			return errors.New("project is required")
		}
	case ChannelGitHub:
		if _, name, _ := strings.Cut(ch.Repo, "/"); !repoPattern.MatchString(ch.Repo) || name == "." || name == ".." {
			return errors.New("repo must be owner/name")
		}
	default:
		return fmt.Errorf("unknown type %q", ch.Type)
	}
	if err := checkHeaders(ch.Headers); err != nil {
		return err
	}
	return checkURL(ch)
}

// checkHeaders refuses a header name that is not a token and a value with a
// control character. The error never shows a value.
func checkHeaders(headers map[string]string) error {
	for h, v := range headers {
		if h == "" || strings.ContainsFunc(h, func(r rune) bool { return r <= ' ' || r >= 0x7f || r == ':' }) {
			return errors.New("a header name is not valid")
		}
		if hasControl(v, true) {
			return fmt.Errorf("header %s has a control character (a trailing newline?)", h)
		}
	}
	return nil
}

// hasControl reports a control character in s (a tab may be allowed).
func hasControl(s string, tabOK bool) bool {
	return strings.ContainsFunc(s, func(r rune) bool { return (r < ' ' || r == 0x7f) && (r != '\t' || !tabOK) })
}

// checkURL requires an absolute https URL with a host and no user info.
// Plain http is for loopback, and for a webhook or CloudEvents receiver
// inside the cluster (a *.svc host, such as a Knative broker).
func checkURL(ch AlertChannel) error {
	raw := endpoint(ch)
	if raw == "" {
		return errors.New("url is required")
	}
	if strings.ContainsFunc(raw, func(r rune) bool { return r <= ' ' || r == 0x7f }) {
		return errors.New("url has a space or a control character (a trailing newline?)")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Opaque != "" || u.Hostname() == "" {
		return errors.New("url must be absolute: https://host/path")
	}
	if u.User != nil {
		// A password in a URL sits in the alerts file or in a variable
		// read as a URL; a header from a Secret keeps it out of both.
		return errors.New("url has user info (user:password@host): give credentials as a header from a Secret, e.g. headersEnv: {Authorization: VAR}")
	}
	host := strings.ToLower(u.Hostname())
	ip := net.ParseIP(host)
	inCluster := strings.HasSuffix(host, ".svc") || strings.Contains(host, ".svc.")
	switch {
	case u.Scheme == "https":
	case u.Scheme != "http":
		return errors.New("url must be https")
	case host == "localhost" || ip != nil && ip.IsLoopback():
	case inCluster && (ch.Type == ChannelWebhook || ch.Type == ChannelCloudEvents):
	default:
		return errors.New("url must be https (http is only for loopback and for a webhook or cloudevents receiver at a *.svc host)")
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

// Notify implements ports.AlertNotifier. A failed delivery is a
// *domain.AlertDeliveryError that says how long the channel asked to wait.
// A ticket channel looks its ticket key up before it creates, so every
// failure is safe to retry and none reports Unknown. A chat channel is
// delivered at least once: a request that may have been processed is not
// repeated within the notification, but the evaluator retries it (B103).
func (n *AlertChannels) Notify(ctx context.Context, name string, a domain.Alert) error {
	ch, ok := n.Channels[name]
	if !ok {
		return fmt.Errorf("unknown alert channel %q", name)
	}
	ticket := ticketKey(name, a.DedupKey)
	body, contentType, err := alertBody(ch, a, n.Source, ticket)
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
	timeout := n.Timeout
	if timeout <= 0 {
		timeout = notifyTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	c := &CloudEvents{Sink: endpoint(ch), Headers: headers, Client: n.Client, create: !deduplicates(ch.Type), sleep: n.sleep}
	cl := c.client()
	if createsTicket(ch.Type) {
		found, err := c.findTicket(ctx, cl, ch.Type, ticket, a.Until.Add(-ticketLookback))
		if err != nil || found {
			return toDeliveryError(err)
		}
	}
	return toDeliveryError(c.post(ctx, cl, body, contentType))
}

// toDeliveryError carries the wait a failed request asked for (nil stays nil).
func toDeliveryError(err error) error {
	var pe *postError
	if errors.As(err, &pe) {
		return &domain.AlertDeliveryError{Err: err, RetryAfter: pe.after}
	}
	return err
}

// deduplicates reports the channels whose receiver collapses a repeated
// request by key: PagerDuty (dedup_key), Opsgenie (alias), CloudEvents (id)
// and the generic webhook, whose receiver is asked to deduplicate on
// dedup_key. On the others a repeated request is a second chat message or
// ticket, so it is repeated within one notification only when the first
// certainly never arrived.
func deduplicates(channelType string) bool {
	switch channelType {
	case ChannelWebhook, ChannelPagerDuty, ChannelOpsgenie, ChannelCloudEvents:
		return true
	}
	return false
}

// createsTicket reports the ticket channels: a repeated request is a second
// ticket, so they look the ticket up before each create.
func createsTicket(channelType string) bool {
	switch channelType {
	case ChannelJira, ChannelGitHub, ChannelServiceNow:
		return true
	}
	return false
}

// alertBody is the request body of a channel. ticket is the key a ticket
// channel files the firing under (see ticketKey).
func alertBody(ch AlertChannel, a domain.Alert, source, ticket string) ([]byte, string, error) {
	const jsonType = "application/json"
	switch ch.Type {
	case ChannelSlack:
		b, err := json.Marshal(map[string]string{"text": alertSummary(a)})
		return b, jsonType, err
	case ChannelPagerDuty:
		b, err := json.Marshal(map[string]any{
			"routing_key": ch.RoutingKey, "event_action": "trigger", "dedup_key": a.DedupKey,
			"payload": map[string]any{"summary": alertSummary(a), "source": cmp.Or(source, "cigua"), "severity": pagerDutySeverity(a.Severity),
				"custom_details": alertJSON(a)},
			"links": links(a),
		})
		return b, jsonType, err
	case ChannelCloudEvents:
		b, err := json.Marshal(ocsf.CloudEvent(a.DedupKey, cmp.Or(source, "cigua"), ocsf.TypeAlertFired, a.Until, alertJSON(a)))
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
		b, err := json.Marshal(map[string]any{"message": truncate(alertTitle(a), 130), "alias": a.DedupKey, "description": alertSummary(a),
			"priority": opsgeniePriority(a.Severity), "source": cmp.Or(source, "cigua"), "tags": append([]string{ciguaLabel}, ch.Labels...),
			"details": map[string]string{"rule": a.Rule, "count": strconv.Itoa(a.Count), "query": a.Query, "link": a.Link}})
		return b, jsonType, err
	case ChannelJira:
		b, err := json.Marshal(map[string]any{"fields": map[string]any{"project": map[string]string{"key": ch.Project},
			"issuetype": map[string]string{"name": cmp.Or(ch.IssueType, "Task")}, "summary": alertTitle(a),
			"description": alertSummary(a) + "\n\nDedup key: " + a.DedupKey, labels: append([]string{ciguaLabel, ticket}, ch.Labels...)}})
		return b, jsonType, err
	case ChannelGitHub:
		b, err := json.Marshal(map[string]any{"title": alertTitle(a), labels: append([]string{ciguaLabel}, ch.Labels...),
			"body": alertSummary(a) + "\n\nDedup key: `" + a.DedupKey + "`\n\n<!-- " + ticket + " -->"})
		return b, jsonType, err
	case ChannelServiceNow:
		u := servicenowUrgency(a.Severity)
		b, err := json.Marshal(map[string]any{"short_description": alertTitle(a), "description": alertSummary(a) + "\n\nDedup key: " + a.DedupKey,
			"urgency": u, "impact": u, "correlation_id": ticket, "correlation_display": "Cigua"})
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

// truncate cuts s between characters to at most n UTF-16 units, the way
// the ticket APIs count a length limit.
func truncate(s string, n int) string {
	units := 0
	for i, r := range s {
		if units += utf16.RuneLen(r); units > n {
			return s[:i]
		}
	}
	return s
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
