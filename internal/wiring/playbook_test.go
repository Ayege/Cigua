package wiring

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ayege/cigua/api/v1alpha1"
	"github.com/ayege/cigua/catalog"
)

const playbookYAML = `apiVersion: cigua.dev/v1beta1
kind: ResponsePlaybook
metadata: {name: probe}
spec:
  detections: [%s]
  agents: ["spiffe://acme.dev/ns/support/*"]
  actions:
    quarantine: {durationSeconds: 3600}
    ticket: {channel: jira}
  enforce: true
`

// A guard loads the ResponsePlaybooks of its config directory, and refuses
// one that names a detection the catalog does not have: it would never run.
func TestGuardLoadsPlaybooks(t *testing.T) {
	dir := t.TempDir()
	write := func(id string) {
		if err := os.WriteFile(filepath.Join(dir, "pb.yaml"), []byte(strings.Replace(playbookYAML, "%s", id, 1)), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("CG-MT-002")
	empty := filepath.Join(t.TempDir(), "plugins.yaml")
	_ = os.WriteFile(empty, []byte("plugins: []\n"), 0o600)
	g, err := BuildGuard(context.Background(), GuardOptions{ConfigDir: dir, PluginsFile: empty, NoBuiltinDetectors: true})
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	pbs := g.Inspect.Playbooks.Source()
	if len(pbs) != 1 || pbs[0].Name != "probe" || pbs[0].Quarantine != time.Hour || pbs[0].Ticket != "jira" || !pbs[0].Enforce {
		t.Fatalf("playbooks = %+v", pbs)
	}
	write("CG-MT-999")
	if _, err := BuildGuard(context.Background(), GuardOptions{ConfigDir: dir, PluginsFile: empty, NoBuiltinDetectors: true}); err == nil ||
		!strings.Contains(err.Error(), "not in the catalog") {
		t.Fatalf("an unknown detection: %v", err)
	}
	b, err := v1alpha1.LoadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := (ConfigChecks{}).ResponsePlaybook(b.Playbooks[0]); err == nil {
		t.Fatal("the operator's check must refuse what the guard refuses")
	}
}

// The guard takes ticket channels only: alert rules run in cigua-store.
func TestPlaybookChannels(t *testing.T) {
	path := filepath.Join(t.TempDir(), "channels.yaml")
	_ = os.WriteFile(path, []byte("channels:\n  jira: {type: jira, url: \"https://acme.atlassian.net\", project: SEC, headersEnv: {Authorization: JIRA_AUTH}}\n"), 0o600)
	env := map[string]string{"JIRA_AUTH": "Basic x"}
	chans, err := PlaybookChannels(path, func(k string) string { return env[k] })
	if err != nil {
		t.Fatal(err)
	}
	if chans.Source != "cigua/guard" || chans.Channels["jira"].Headers["Authorization"] != "Basic x" {
		t.Fatalf("channels = %+v", chans)
	}
	rules := filepath.Join(t.TempDir(), "alerts.yaml")
	_ = os.WriteFile(rules, []byte(strings.Replace(alertsYAML, "%s", catalog.Views()[0].Name, 1)), 0o600)
	env["OPS_URL"], env["PD_KEY"] = "https://hooks.example/x", "k"
	if _, err := PlaybookChannels(rules, func(k string) string { return env[k] }); err == nil || !strings.Contains(err.Error(), "channels only") {
		t.Fatalf("a file with alert rules: %v", err)
	}
}
