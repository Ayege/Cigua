package wiring

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ayege/cigua/adapters/outbound/findingstore"
	"github.com/ayege/cigua/catalog"
	"github.com/ayege/cigua/core/domain"
)

const alertsYAML = `rules:
  - name: pi-burst
    view: %s
    threshold: 5
    window: 10m
    cooldown: 1h
    severity: high
    channels: [ops, pd]
channels:
  ops:
    type: slack
    urlEnv: OPS_URL
  pd:
    type: pagerduty
    routingKeyEnv: PD_KEY
`

func TestLoadAlerts(t *testing.T) {
	view := catalog.Views()[0].Name
	path := filepath.Join(t.TempDir(), "alerts.yaml")
	_ = os.WriteFile(path, []byte(strings.Replace(alertsYAML, "%s", view, 1)), 0o600)
	env := map[string]string{"OPS_URL": "https://hooks.example/x", "PD_KEY": "k"}
	rules, chans, err := LoadAlerts(path, func(k string) string { return env[k] })
	if err != nil {
		t.Fatal(err)
	}
	if r := rules[0]; r.Threshold != 5 || r.Window != 10*time.Minute || r.Cooldown != time.Hour || r.Severity.String() != "high" {
		t.Fatalf("rule: %+v", r)
	}
	if chans.Channels["ops"].URL != "https://hooks.example/x" || chans.Channels["pd"].RoutingKey != "k" {
		t.Fatalf("channels: %+v", chans.Channels)
	}
	delete(env, "PD_KEY")
	if _, _, err := LoadAlerts(path, func(k string) string { return env[k] }); err == nil || !strings.Contains(err.Error(), "PD_KEY") {
		t.Fatalf("a missing secret is an error: %v", err)
	}
	env["PD_KEY"] = "k"
	st, err := findingstore.OpenStore(t.TempDir(), nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	t.Setenv("OPS_URL", "https://hooks.example/x")
	t.Setenv("PD_KEY", "k")
	dir := t.TempDir()
	sup, al, err := StoreAlerting(st, dir, path, "", catalog.Views(), catalog.Default())
	if err != nil || sup == nil || al == nil || len(al.Rules) != 1 {
		t.Fatalf("store alerting: %v", err)
	}
	_ = os.WriteFile(path, []byte(strings.Replace(alertsYAML, "%s", "no-such-view", 1)), 0o600)
	if _, _, err := StoreAlerting(st, dir, path, "", catalog.Views(), catalog.Default()); err == nil {
		t.Fatal("an unknown view is refused at start")
	}
}

func TestStoreAlertingRefusesSubSecondDurations(t *testing.T) {
	st, err := findingstore.OpenStore(t.TempDir(), nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	t.Setenv("OPS_URL", "https://hooks.example/x")
	t.Setenv("PD_KEY", "k")
	y := strings.Replace(alertsYAML, "%s", catalog.Views()[0].Name, 1)
	for name, bad := range map[string]string{
		"window 500ms": strings.Replace(y, "window: 10m", "window: 500ms", 1),
		"cooldown 5ms": strings.Replace(y, "cooldown: 1h", "cooldown: 5ms", 1),
	} {
		path := filepath.Join(t.TempDir(), "alerts.yaml")
		_ = os.WriteFile(path, []byte(bad), 0o600)
		if _, _, err := StoreAlerting(st, t.TempDir(), path, "", catalog.Views(), catalog.Default()); err == nil || !strings.Contains(err.Error(), "pi-burst") {
			t.Errorf("%s: want a start error naming the rule, got %v", name, err)
		}
	}
}

// A rule whose state would outlive the store's retention stops the store at
// start (B104).
func TestStoreAlertingRefusesACooldownPastTheRetention(t *testing.T) {
	st, err := findingstore.OpenStore(t.TempDir(), nil, 30*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	t.Setenv("OPS_URL", "https://hooks.example/x")
	t.Setenv("PD_KEY", "k")
	path := filepath.Join(t.TempDir(), "alerts.yaml")
	_ = os.WriteFile(path, []byte(strings.Replace(alertsYAML, "%s", catalog.Views()[0].Name, 1)), 0o600)
	if _, _, err := StoreAlerting(st, t.TempDir(), path, "", catalog.Views(), catalog.Default()); err == nil || !strings.Contains(err.Error(), "retention of 30m0s") {
		t.Fatalf("want a start error naming the retention, got %v", err)
	}
}

// The store service reads its alert state back from the decision log: a
// restart inside a rule's cooldown sends nothing again.
func TestStoreAlertingDoesNotFireAgainAfterARestart(t *testing.T) {
	var posts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { posts.Add(1) }))
	defer srv.Close()
	t.Setenv("OPS_URL", srv.URL)
	path := filepath.Join(t.TempDir(), "alerts.yaml")
	_ = os.WriteFile(path, []byte(`rules:
  - name: blocked
    view: blocked-tool-calls
    window: 1h
    channels: [ops]
channels:
  ops:
    type: slack
    urlEnv: OPS_URL
`), 0o600)
	ctx, storeDir, dir := context.Background(), t.TempDir(), t.TempDir()
	for run := 0; run < 3; run++ {
		st, err := findingstore.OpenStore(storeDir, catalog.Default(), 0)
		if err != nil {
			t.Fatal(err)
		}
		if run == 0 {
			err = st.Decisions.Put(ctx, domain.DecisionEvent{ID: "call-1", Kind: domain.KindToolCall, Action: domain.ActionBlock, Time: time.Now()})
		}
		_, al, werr := StoreAlerting(st, dir, path, "", catalog.Views(), catalog.Default())
		if err != nil || werr != nil {
			t.Fatal(err, werr)
		}
		fired, err := al.Evaluate(ctx)
		if err != nil || (len(fired) == 1) != (run == 0) {
			t.Fatalf("run %d: fired %+v, %v", run, fired, err)
		}
		if rs := al.Status()[0]; rs.LastFired.IsZero() {
			t.Fatalf("run %d: the last firing is not known", run)
		}
		_ = st.Close()
	}
	if posts.Load() != 1 {
		t.Fatalf("want one notification over three runs, got %d", posts.Load())
	}
}

// A channel that cannot work is refused at start, and the error names the
// rule that uses it and the channel, never the URL (it is a secret).
func TestLoadAlertsRefusesBadChannelURLs(t *testing.T) {
	path := filepath.Join(t.TempDir(), "alerts.yaml")
	_ = os.WriteFile(path, []byte(strings.Replace(alertsYAML, "%s", catalog.Views()[0].Name, 1)), 0o600)
	for _, bad := range []string{"not a url at all", "ftp://x/TOKEN", "https://hooks.example/TOKEN\n", "hooks.example/TOKEN", "http://hooks.example/TOKEN"} {
		env := map[string]string{"OPS_URL": bad, "PD_KEY": "k"}
		_, _, err := LoadAlerts(path, func(k string) string { return env[k] })
		if err == nil || !strings.Contains(err.Error(), "rule pi-burst") || !strings.Contains(err.Error(), "channel ops") {
			t.Errorf("%q: want an error naming the rule and the channel, got %v", bad, err)
		} else if strings.Contains(err.Error(), "TOKEN") || strings.Contains(err.Error(), bad) {
			t.Errorf("%q: the error quotes the URL: %v", bad, err)
		}
	}
	// A password in the URL is refused at load, and the error says where
	// credentials go instead.
	env := map[string]string{"OPS_URL": "https://bot:TOKEN@hooks.example/x", "PD_KEY": "k"}
	_, _, err := LoadAlerts(path, func(k string) string { return env[k] })
	if err == nil || !strings.Contains(err.Error(), "channel ops") || !strings.Contains(err.Error(), "headersEnv") || strings.Contains(err.Error(), "TOKEN") {
		t.Errorf("user info: want an error naming the channel and headersEnv, without the password: %v", err)
	}
}
