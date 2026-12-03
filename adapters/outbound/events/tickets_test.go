package events

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ayege/cigua/core/domain"
)

func TestTicketingChannels(t *testing.T) {
	type call struct {
		path, auth string
		body       map[string]any
	}
	calls := map[string]call{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
	if c := calls["/jira/rest/api/2/issue"]; c.auth != "Basic x" || c.body["fields"].(map[string]any)["project"].(map[string]any)["key"] != "SEC" ||
		c.body["fields"].(map[string]any)["issuetype"].(map[string]any)["name"] != "Task" {
		t.Errorf("jira: %+v", c)
	}
	if c := calls["/repos/o/r/issues"]; c.auth != "Bearer t" || !strings.Contains(c.body["body"].(string), "exfil:1") {
		t.Errorf("github: %+v", c)
	}
	if c := calls["/snow/api/now/table/incident"]; c.body["correlation_id"] != "exfil:1" || c.body["urgency"] != "1" {
		t.Errorf("servicenow: %+v", c)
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
