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

func TestAlertChannelsWireFormats(t *testing.T) {
	type got struct {
		ct   string
		body map[string]any
	}
	var calls []got
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var m map[string]any
		_ = json.Unmarshal(b, &m)
		calls = append(calls, got{r.Header.Get("Content-Type"), m})
		if r.Header.Get("Authorization") == "" && strings.HasSuffix(r.URL.Path, "/hook") {
			w.WriteHeader(http.StatusUnauthorized)
		}
	}))
	defer srv.Close()
	n := &AlertChannels{Source: "cigua/store", Channels: map[string]AlertChannel{
		"hook":  {Type: ChannelWebhook, URL: srv.URL + "/hook", Headers: map[string]string{"Authorization": "Bearer x"}},
		"slack": {Type: ChannelSlack, URL: srv.URL + "/slack"},
		"pd":    {Type: ChannelPagerDuty, URL: srv.URL + "/pd", RoutingKey: "rk"},
		"ce":    {Type: ChannelCloudEvents, URL: srv.URL + "/ce"},
	}}
	if err := n.Validate(); err != nil {
		t.Fatal(err)
	}
	a := domain.Alert{Rule: "pi-burst", Severity: domain.SeverityCritical, Count: 3, Suppressed: 1, Collection: "findings",
		Query: "severity>=high", Since: time.Unix(0, 0), Until: time.Unix(600, 0), Link: "https://console/findings?q=x", DedupKey: "pi-burst:1"}
	for _, ch := range []string{"hook", "slack", "pd", "ce"} {
		if err := n.Notify(context.Background(), ch, a); err != nil {
			t.Fatalf("%s: %v", ch, err)
		}
	}
	if len(calls) != 4 {
		t.Fatalf("calls: %d", len(calls))
	}
	if c := calls[0]; c.body["rule"] != "pi-burst" || c.body["count"] != float64(3) || c.body["link"] == nil {
		t.Errorf("webhook: %+v", c)
	}
	if c := calls[1]; !strings.Contains(c.body["text"].(string), "pi-burst: 3 findings") || !strings.Contains(c.body["text"].(string), "1 suppressed") {
		t.Errorf("slack: %+v", c)
	}
	if c := calls[2]; c.body["routing_key"] != "rk" || c.body["dedup_key"] != "pi-burst:1" || c.body["payload"].(map[string]any)["severity"] != "critical" {
		t.Errorf("pagerduty: %+v", c)
	}
	if c := calls[3]; !strings.HasPrefix(c.ct, "application/cloudevents+json") || c.body["type"] != "dev.cigua.alert.fired.v1" || c.body["id"] != "pi-burst:1" {
		t.Errorf("cloudevents: %+v", c)
	}
	if err := n.Notify(context.Background(), "nope", a); err == nil {
		t.Error("unknown channel accepted")
	}
	bad := &AlertChannels{Channels: map[string]AlertChannel{"x": {Type: ChannelPagerDuty}}}
	if bad.Validate() == nil {
		t.Error("pagerduty without a routing key accepted")
	}
}
