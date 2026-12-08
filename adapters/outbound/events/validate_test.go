package events

import (
	"strings"
	"testing"
)

func TestAlertChannelValidationIsStrict(t *testing.T) {
	const secret = "SUPERSECRETTOKEN"
	auth := map[string]string{"Authorization": "Bearer x"}
	for name, ch := range map[string]AlertChannel{
		"not a url":             {Type: ChannelSlack, URL: "not a url at all " + secret},
		"ftp":                   {Type: ChannelWebhook, URL: "ftp://x/" + secret},
		"newline":               {Type: ChannelSlack, URL: "https://hooks.example.com/" + secret + "\n"},
		"space":                 {Type: ChannelSlack, URL: "https://hooks.example.com/a b"},
		"jira without a scheme": {Type: ChannelJira, URL: "jira.example.com", Project: "SEC"},
		"no host":               {Type: ChannelTeams, URL: "https:///workflows/" + secret},
		"scheme only":           {Type: ChannelTeams, URL: "https://"},
		"opaque":                {Type: ChannelTeams, URL: "https:hooks.example.com"},
		"relative":              {Type: ChannelWebhook, URL: "//hooks.example.com/x"},
		"http to the internet":  {Type: ChannelWebhook, URL: "http://hooks.example.com/" + secret},
		"http slack in cluster": {Type: ChannelSlack, URL: "http://slack-proxy.tools.svc/" + secret},
		"http looks loopback":   {Type: ChannelWebhook, URL: "http://127.0.0.1.example.com/x"},
		"header newline":        {Type: ChannelWebhook, URL: "https://h.example.com", Headers: map[string]string{"Authorization": "Bearer " + secret + "\n"}},
		"header name":           {Type: ChannelWebhook, URL: "https://h.example.com", Headers: map[string]string{"X Bad": "v"}},
		"routing key newline":   {Type: ChannelOpsgenie, RoutingKey: secret + "\r\n"},
		"repo /":                {Type: ChannelGitHub, Repo: "/", Headers: auth},
		"repo o/":               {Type: ChannelGitHub, Repo: "o/", Headers: auth},
		"repo /r":               {Type: ChannelGitHub, Repo: "/r", Headers: auth},
		"repo ../admin":         {Type: ChannelGitHub, Repo: "../admin", Headers: auth},
		"repo o/..":             {Type: ChannelGitHub, Repo: "o/..", Headers: auth},
		"repo o/r?x":            {Type: ChannelGitHub, Repo: "o/r?x", Headers: auth},
		"repo with a space":     {Type: ChannelGitHub, Repo: "o/r r", Headers: auth},
		"user and password":     {Type: ChannelJira, URL: "https://bot:" + secret + "@jira.example.com", Project: "SEC"},
		"user only":             {Type: ChannelWebhook, URL: "https://" + secret + "@hooks.example.com/x"},
		"empty user info":       {Type: ChannelServiceNow, URL: "https://@acme.service-now.com"},
		"user info on loopback": {Type: ChannelWebhook, URL: "http://bot:" + secret + "@127.0.0.1:8080/hook"},
	} {
		err := (&AlertChannels{Channels: map[string]AlertChannel{"chan-1": ch}}).Validate()
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		if !strings.Contains(err.Error(), "chan-1") || strings.Contains(err.Error(), secret) {
			t.Errorf("%s: the error names the channel and never the value: %v", name, err)
		}
	}
	// User info is refused with a pointer to the secret-based way.
	err := (&AlertChannels{Channels: map[string]AlertChannel{"jira": {Type: ChannelJira, URL: "https://bot:pw@jira.example.com", Project: "SEC"}}}).Validate()
	if err == nil || !strings.Contains(err.Error(), "user info") || !strings.Contains(err.Error(), "headersEnv") {
		t.Errorf("user info: want an error naming headersEnv, got %v", err)
	}
	ok := &AlertChannels{Channels: map[string]AlertChannel{
		"https":     {Type: ChannelSlack, URL: "https://hooks.example.com/services/T/B/x?sig=1"},
		"loopback":  {Type: ChannelWebhook, URL: "http://127.0.0.1:8080/hook"},
		"localhost": {Type: ChannelJira, URL: "http://localhost:8080", Project: "SEC"},
		"ipv6":      {Type: ChannelTeams, URL: "http://[::1]:9000/x"},
		"broker":    {Type: ChannelCloudEvents, URL: "http://broker-ingress.knative-eventing.svc/cigua/default"},
		"in-cluster": {Type: ChannelWebhook, URL: "http://receiver.soc.svc.cluster.local:8080/alerts",
			Headers: map[string]string{"X-Token": "a b\tc"}},
		"github": {Type: ChannelGitHub, Repo: "acme-corp/security.ops_1", Headers: auth},
		"pd":     {Type: ChannelPagerDuty, RoutingKey: "k"},
	}}
	if err := ok.Validate(); err != nil {
		t.Fatalf("valid channels refused: %v", err)
	}
	if err := ok.Check("https"); err != nil {
		t.Fatal(err)
	}
	if err := ok.Check("nope"); err == nil || !strings.Contains(err.Error(), "nope") {
		t.Fatalf("an unknown channel is an error: %v", err)
	}
}
