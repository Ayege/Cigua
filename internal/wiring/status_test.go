package wiring

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/ayege/cigua/adapters/inbound/httpapi"
)

// TestGuardStatusReportsWhatRuns (ADR-0074): the status holds the profile
// the guard runs for routes that name none, the bindings as set, whether
// session keys loaded and how plugins are reached, and none of the paths
// or names it was given (the config and key directories, the key id, the
// plugin's name and endpoint).
func TestGuardStatusReportsWhatRuns(t *testing.T) {
	dir, keys := t.TempDir(), t.TempDir()
	prof := "apiVersion: cigua.dev/v1alpha1\nkind: SecurityProfile\nmetadata: {name: strict}\nspec: {defaultAction: block}\n"
	if err := os.WriteFile(filepath.Join(dir, "p.yaml"), []byte(prof), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(keys, "sessionkey-7"), []byte(testSessionKey), 0o600); err != nil {
		t.Fatal(err)
	}
	plugins := filepath.Join(t.TempDir(), "plugins.yaml")
	if err := os.WriteFile(plugins, []byte("plugins:\n- {name: sidecar-det, kind: Detector, endpoint: 127.0.0.1:50999}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	g, err := BuildGuard(context.Background(), GuardOptions{ConfigDir: dir, PluginsFile: plugins, NoBuiltinDetectors: true,
		DefaultProfile: "strict", NoReasoningBinding: true, NoA2ABinding: true, SessionKeysDir: keys, Version: "9.9.9"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(g.Close)
	st := g.Status(httpapi.DeploymentStatus{ResponseInspection: true})
	want := httpapi.DeploymentStatus{Version: "9.9.9", Identity: httpapi.IdentityStatus{SessionKeysLoaded: true},
		Policy:  httpapi.PolicyStatus{Bundles: []httpapi.PolicyBundleStatus{}},
		Plugins: httpapi.PluginsStatus{TLS: true, IdentitiesPinned: false}, State: "memory", FlowStore: "memory",
		DefaultProfile: "strict", ResponseInspection: true}
	gotJSON, _ := json.Marshal(st)
	wantJSON, _ := json.Marshal(want)
	if string(gotJSON) != string(wantJSON) {
		t.Fatalf("status\n got %s\nwant %s", gotJSON, wantJSON)
	}
	noFiles(t, "status", string(gotJSON), dir, keys, plugins, "sessionkey-7", "sidecar-det", "127.0.0.1:50999")

	// Without -profile the guard runs the profile named default, or the
	// built-in one.
	g2, err := BuildGuard(context.Background(), GuardOptions{PluginsFile: emptyPlugins(t), NoBuiltinDetectors: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(g2.Close)
	if st := g2.Status(httpapi.DeploymentStatus{}); st.DefaultProfile != "default" || !st.ReasoningBind || !st.A2ABind ||
		st.Identity.SessionKeysLoaded || !st.Plugins.TLS || !st.Plugins.IdentitiesPinned {
		t.Fatalf("defaults %+v", st)
	}
}
