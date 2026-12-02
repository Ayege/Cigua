package wiring

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ayege/cigua/adapters/outbound/findingstore"
	"github.com/ayege/cigua/catalog"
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
