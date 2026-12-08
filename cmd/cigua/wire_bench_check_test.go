package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ayege/cigua/adapters/inbound/cli"
	"github.com/ayege/cigua/adapters/outbound/credentials"
	"github.com/ayege/cigua/catalog"
	"github.com/ayege/cigua/internal/wiring"
)

// The Bench checks file names the job's certificate once, as the plugins
// file does, and each check states how it reaches its plugin (ADR-0046
// decision 1). This is the file the chart renders.
func TestLoadBenchChecksTransport(t *testing.T) {
	dir := t.TempDir()
	write := func(body string) string {
		p := filepath.Join(dir, "checks.yaml")
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	checks, err := loadBenchChecks(write(`tls: {cert: /s/tls.crt, key: /s/tls.key, bundle: /s/ca.crt}
checks:
  - {name: a, detector: coraza-crs, endpoint: "cigua-coraza:50061", suite: seed, tls: true, identity: ["spiffe://cluster.local/ns/cigua/sa/cigua-coraza"]}
  - {name: b, detector: toy, endpoint: "toy:50051", suite: seed, plaintext: true}
`))
	if err != nil {
		t.Fatal(err)
	}
	want := credentials.TLSFiles{Cert: "/s/tls.crt", Key: "/s/tls.key", Bundle: "/s/ca.crt"}
	if checks[0].clientTLS != want || len(checks[0].Identity) != 1 || checks[0].Identity[0] != "spiffe://cluster.local/ns/cigua/sa/cigua-coraza" {
		t.Errorf("tls check: %+v, want the job's files and the pinned id", checks[0])
	}
	if checks[1].clientTLS != (credentials.TLSFiles{}) || !checks[1].Plaintext {
		t.Errorf("plaintext check: %+v, want no client files", checks[1])
	}
	if _, err := loadBenchChecks(write("tls: {cert: /s/tls.crt}\nchecks: []\n")); err == nil {
		t.Error("a tls block without key and bundle was accepted")
	}
}

// B46: the bench job reads its sink headers like the guard and the worker;
// a header variable that is named but empty stops it before any check runs.
func TestBenchCheckSinkHeadersComeFromTheEnvironment(t *testing.T) {
	cfg := filepath.Join(t.TempDir(), "checks.yaml")
	if err := os.WriteFile(cfg, []byte("checks:\n  - {name: a, detector: toy, endpoint: \"toy:50051\", suite: seed, plaintext: true}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	env := &cli.Env{Out: &out, Err: &out, Version: "test", Catalog: catalog.Default(), Getenv: func(k string) string {
		return map[string]string{"K_SINK": "http://cigua-siem:8088/events", wiring.SinkHeadersEnv: "Authorization=SIEM_AUTH"}[k]
	}}
	if code := newApp().Run(context.Background(), env, []string{"bench", "check", "--config", cfg}); code != 2 || !strings.Contains(out.String(), "SIEM_AUTH is not set") {
		t.Fatalf("exit %d, want 2 naming the unset variable:\n%s", code, out.String())
	}
}
