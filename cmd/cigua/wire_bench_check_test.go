package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/ayege/cigua/adapters/outbound/credentials"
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
