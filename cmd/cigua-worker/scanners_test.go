package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ayege/cigua/adapters/outbound/pluginrt"
)

// B274: with -scanner-namespace the worker runs its Scanner plugins as Jobs
// and refuses one that cannot run sandboxed; without it they run in process.
func TestScannerRunner(t *testing.T) {
	kc := filepath.Join(t.TempDir(), "kubeconfig")
	if err := os.WriteFile(kc, []byte(`apiVersion: v1
kind: Config
clusters: [{name: c, cluster: {server: "https://127.0.0.1:1"}}]
users: [{name: u, user: {token: t}}]
contexts: [{name: c, context: {cluster: c, user: u}}]
current-context: c
`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KUBECONFIG", kc)
	image := pluginrt.PluginSpec{Name: "modelscan", Kind: "Scanner", Image: "ghcr.io/ayege/cigua-modelscan@sha256:" + strings.Repeat("a", 64)}
	command := pluginrt.PluginSpec{Name: "local", Kind: "Scanner", Command: []string{"scan"}}

	r, err := scannerRunner([]pluginrt.PluginSpec{image}, "scans", "scanner-sa", 2)
	if j, ok := r.(*pluginrt.JobScanners); err != nil || !ok || j.Namespace != "scans" || j.ServiceAccount != "scanner-sa" {
		t.Fatalf("jobs: %T %v", r, err)
	}
	if _, err := scannerRunner([]pluginrt.PluginSpec{command}, "scans", "scanner-sa", 2); err == nil {
		t.Fatal("a command scanner accepted as a Job")
	}
	if r, err := scannerRunner([]pluginrt.PluginSpec{command}, "", "", 2); err != nil {
		t.Fatal(err)
	} else if _, ok := r.(*pluginrt.ProcessScanners); !ok {
		t.Fatalf("in process: %T", r)
	}
}
