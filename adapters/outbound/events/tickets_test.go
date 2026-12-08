package events

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/ayege/cigua/core/domain"
)

func TestTicketingChannels(t *testing.T) {
	type call struct {
		path, auth string
		body       map[string]any
	}
	calls := map[string]call{}
	lookups := map[string]url.Values{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet { // a ticket lookup that finds nothing
			lookups[r.URL.Path] = r.URL.Query()
			_, _ = w.Write([]byte(map[bool]string{true: "[]", false: `{"issues": [], "result": []}`}[strings.HasSuffix(r.URL.Path, "/issues")]))
			return
		}
		b, _ := io.ReadAll(r.Body)
		var m map[string]any
		_ = json.Unmarshal(b, &m)
		calls[r.URL.Path] = call{r.URL.Path, r.Header.Get("Authorization"), m}
		w.WriteHeader(http.StatusCreated)
	}))
	defer srv.Close()
	n := &AlertChannels{Source: "cigua/store", Channels: map[string]AlertChannel{
		"teams": {Type: ChannelTeams, URL: srv.URL + "/teams"},
		"og":    {Type: ChannelOpsgenie, URL: srv.URL + "/v2/alerts", RoutingKey: "gk", Labels: []string{"ai"}},
		"jira":  {Type: ChannelJira, URL: srv.URL + "/jira", Project: "SEC", Headers: map[string]string{"Authorization": "Basic x"}},
		"gh":    {Type: ChannelGitHub, URL: srv.URL + "/repos/o/r/issues", Repo: "o/r", Headers: map[string]string{"Authorization": "Bearer t"}},
		"snow":  {Type: ChannelServiceNow, URL: srv.URL + "/snow", Headers: map[string]string{"Authorization": "Basic y"}},
	}}
	if err := n.Validate(); err != nil {
		t.Fatal(err)
	}
	a := domain.Alert{Rule: "exfil", Severity: domain.SeverityHigh, Count: 5, Collection: "decisions", Query: "id=CG-EXF-003",
		Since: time.Unix(0, 0), Until: time.Unix(600, 0), Link: "https://console/x", DedupKey: "exfil:1"}
	for name := range n.Channels {
		if err := n.Notify(context.Background(), name, a); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	card := calls["/teams"].body["attachments"].([]any)[0].(map[string]any)
	if card["contentType"] != "application/vnd.microsoft.card.adaptive" {
		t.Errorf("teams: %v", card)
	}
	if c := calls["/v2/alerts"]; c.auth != "GenieKey gk" || c.body["alias"] != "exfil:1" || c.body["priority"] != "P2" {
		t.Errorf("opsgenie: %+v", c)
	}
	// Each ticket is filed under its channel's ticket key, looked up first.
	jiraKey, ghKey, snowKey := ticketKey("jira", "exfil:1"), ticketKey("gh", "exfil:1"), ticketKey("snow", "exfil:1")
	if c := calls["/jira/rest/api/2/issue"]; c.auth != "Basic x" || c.body["fields"].(map[string]any)["project"].(map[string]any)["key"] != "SEC" ||
		c.body["fields"].(map[string]any)["issuetype"].(map[string]any)["name"] != "Task" ||
		!slices.Contains(c.body["fields"].(map[string]any)["labels"].([]any), any(jiraKey)) {
		t.Errorf("jira: %+v", c)
	}
	if q := lookups["/jira/rest/api/2/search/jql"]; q.Get("jql") != `labels = "`+jiraKey+`"` || q.Get("fields") != "labels" {
		t.Errorf("jira lookup: %v", q)
	}
	if c := calls["/repos/o/r/issues"]; c.auth != "Bearer t" || !strings.Contains(c.body["body"].(string), "exfil:1") ||
		!slices.Contains(c.body["labels"].([]any), any(ghKey)) {
		t.Errorf("github: %+v", c)
	}
	if q := lookups["/repos/o/r/issues"]; q.Get("labels") != ghKey || q.Get("state") != "all" {
		t.Errorf("github lookup: %v", q)
	}
	if c := calls["/snow/api/now/table/incident"]; c.body["correlation_id"] != snowKey || c.body["urgency"] != "1" ||
		!strings.Contains(c.body["description"].(string), "Dedup key: exfil:1") {
		t.Errorf("servicenow: %+v", c)
	}
	if q := lookups["/snow/api/now/table/incident"]; q.Get("sysparm_query") != "correlation_id="+snowKey {
		t.Errorf("servicenow lookup: %v", q)
	}
	if len(jiraKey) > 50 || jiraKey == ghKey || ticketKey("jira", "exfil:2") == jiraKey || strings.ContainsAny(jiraKey, " ^,\"") {
		t.Errorf("ticket keys are short, per channel and firing, and safe in labels and queries: %s %s", jiraKey, ghKey)
	}
	for name, ch := range map[string]AlertChannel{
		"jira without project": {Type: ChannelJira, URL: "https://j"},
		"github bad repo":      {Type: ChannelGitHub, Repo: "r"},
		"opsgenie without key": {Type: ChannelOpsgenie},
		"servicenow no url":    {Type: ChannelServiceNow},
	} {
		if (&AlertChannels{Channels: map[string]AlertChannel{"x": ch}}).Validate() == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if endpoint(AlertChannel{Type: ChannelGitHub, Repo: "o/r"}) != "https://api.github.com/repos/o/r/issues" {
		t.Error("github default endpoint")
	}
}

// Opsgenie takes at most 130 characters: a long title is cut between
// characters, never inside one.
func TestOpsgenieMessageIsCutBetweenCharacters(t *testing.T) {
	for _, rule := range []string{"x" + strings.Repeat("é", 80), strings.Repeat("警", 60), strings.Repeat("é", 200),
		strings.Repeat("🚨", 100), "x" + strings.Repeat("🚨", 100), strings.Repeat("a", 200), "short"} {
		a := domain.Alert{Rule: rule, Count: 1, Collection: "findings"}
		b, _, err := alertBody(AlertChannel{Type: ChannelOpsgenie}, a, "", "")
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]any
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatal(err)
		}
		msg, title := m["message"].(string), alertTitle(a)
		units := len(utf16.Encode([]rune(msg)))
		if units > 130 || strings.ContainsRune(msg, utf8.RuneError) || !strings.HasPrefix(title, msg) {
			t.Errorf("rule of %d bytes: message %q (%d characters)", len(rule), msg, units)
		}
		if msg != title && units < 129 {
			t.Errorf("rule of %d bytes: cut to %d characters, more than needed", len(rule), units)
		}
	}
}
