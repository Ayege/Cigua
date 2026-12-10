package events

import (
	"cmp"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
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
	// GitHub files the key in the body, not as a label: a repository does
	// not gain a label per ticket (B323).
	if c := calls["/repos/o/r/issues"]; c.auth != "Bearer t" || !strings.Contains(c.body["body"].(string), "exfil:1") ||
		!strings.HasSuffix(c.body["body"].(string), "\n\n<!-- "+ghKey+" -->") || !slices.Equal(c.body["labels"].([]any), []any{"cigua"}) {
		t.Errorf("github: %+v", c)
	}
	if q := lookups["/repos/o/r/issues"]; q.Get("labels") != "cigua" || q.Get("state") != "all" ||
		q.Get("since") != a.Until.Add(-ticketLookback).UTC().Format(time.RFC3339) || q.Get("per_page") != githubPageSize {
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

// The GitHub lookup reads the issues labelled cigua updated since shortly
// before the firing, page by page on the channel's own host, and counts an
// issue whose body carries the key, or, filed before B323, whose label is
// the key.
func TestGitHubLookupReadsBodiesPageByPage(t *testing.T) {
	key := ticketKey("gh", testAlert.DedupKey)
	var elsewhere atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { elsewhere.Add(1) }))
	defer other.Close()
	for name, tc := range map[string]struct {
		pages   []string // the issue lists, one per page
		next    string   // the Link of every page but the last ("" = same host)
		creates int32
		err     string
	}{
		"found on page 2":      {[]string{`[{"body": "other <!-- cigua-alert-0000000000000000 -->"}]`, `[{"body": "x\n\n<!-- ` + key + ` -->"}]`}, "", 0, ""},
		"filed before B323":    {[]string{`[{"body": "x", "labels": [{"name": "cigua"}, {"name": "` + key + `"}]}]`}, "", 0, ""},
		"key in the text only": {[]string{`[{"body": "` + key + `"}]`}, "", 1, ""},
		"not filed":            {[]string{`[]`, `[{"body": null}]`}, "", 1, ""},
		"next page elsewhere":  {[]string{`[]`, `[]`}, other.URL + "/repos/o/r/issues?page=2", 0, "another host"},
		"too many pages":       {slices.Repeat([]string{`[]`}, maxTicketPages+1), "", 0, "pages"},
	} {
		var creates atomic.Int32
		var srv *httptest.Server
		srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost {
				creates.Add(1)
				w.WriteHeader(http.StatusCreated)
				return
			}
			page, _ := strconv.Atoi(cmp.Or(r.URL.Query().Get("page"), "1"))
			if page < len(tc.pages) {
				next := cmp.Or(tc.next, srv.URL+"/repos/o/r/issues?page="+strconv.Itoa(page+1))
				w.Header().Set("Link", "<"+next+`>; rel="next", <`+srv.URL+`/repos/o/r/issues?page=99>; rel="last"`)
			}
			_, _ = w.Write([]byte(tc.pages[page-1]))
		}))
		ch := AlertChannel{Type: ChannelGitHub, URL: srv.URL + "/repos/o/r/issues", Repo: "o/r", Headers: map[string]string{"Authorization": "Bearer t"}}
		err := (&AlertChannels{Channels: map[string]AlertChannel{"gh": ch}, sleep: (&sleeps{}).sleep}).Notify(context.Background(), "gh", testAlert)
		srv.Close()
		if creates.Load() != tc.creates || tc.err == "" && err != nil || tc.err != "" && (err == nil || !strings.Contains(err.Error(), tc.err)) {
			t.Errorf("%s: %d creates, %v", name, creates.Load(), err)
		}
	}
	if elsewhere.Load() != 0 {
		t.Fatal("a next page on another host was read with the channel's token")
	}
}

// A next page is read only on the scheme and host of the lookup, which
// carries the channel's token. A host is case-insensitive.
func TestTicketPagesStayOnTheHost(t *testing.T) {
	const at = "https://api.github.com/repos/o/r/issues?labels=cigua"
	for next, want := range map[string]bool{
		"https://api.github.com/repositories/1/issues?page=2": true,
		"https://API.GitHub.com/repositories/1/issues?page=2": true,
		"https://api.github.com:8443/repositories/1/issues":   false,
		"http://api.github.com/repositories/1/issues":         false,
		"https://evil.example/repositories/1/issues":          false,
		"/repositories/1/issues?page=2":                       false,
		"https://api.github.com/%zz":                          false,
	} {
		if got := sameHost(at, next); got != want {
			t.Errorf("%s: same host %v, want %v", next, got, want)
		}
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
