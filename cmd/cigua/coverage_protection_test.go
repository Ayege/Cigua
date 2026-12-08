package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// cigua coverage prints the CG-POS-028 findings, most severe first, with the
// setting and its fix (B238: sessionSource client is one of them).
func TestCoveragePrintsWeakSettings(t *testing.T) {
	dir := t.TempDir()
	cfg := `apiVersion: cigua.dev/v1alpha1
kind: AgentPolicy
metadata: {name: payments}
spec:
  agents: ["spiffe://acme/pay"]
  sessionSource: client
  flow: {mode: monitor}
---
apiVersion: cigua.dev/v1alpha1
kind: GatewayPolicy
metadata: {name: chat}
spec: {targetRef: chat, failureMode: open, requestsPerMinute: 60}
`
	if err := os.WriteFile(filepath.Join(dir, "policy.yaml"), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out := runCLI(t, "coverage", "--config", dir, "--bench", "", "--plugin-index", "")
	if code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	i := strings.Index(out, "Settings that weaken protection (CG-POS-028)")
	if i < 0 {
		t.Fatalf("no CG-POS-028 section:\n%s", out)
	}
	table := out[i:]
	for _, want := range []string{"AgentPolicy/payments", "spec.sessionSource", "sessionSource: client", "spec.flow.mode",
		"GatewayPolicy/chat", "spec.failureMode", "SecurityProfile/default", "spec.session.enabled"} {
		if !strings.Contains(table, want) {
			t.Errorf("table lacks %q:\n%s", want, table)
		}
	}
	// Most severe first: every high row comes before every medium and low row.
	lines := strings.Split(strings.TrimSpace(table), "\n")[2:]
	seenLower := false
	for _, l := range lines {
		high := strings.HasPrefix(l, "high")
		if high && seenLower {
			t.Fatalf("not sorted by severity:\n%s", table)
		}
		seenLower = seenLower || !high
	}
	// The JSON form carries them as findings.
	code, out = runCLI(t, "coverage", "--config", dir, "--bench", "", "--plugin-index", "", "--format", "json")
	if code != 0 {
		t.Fatalf("json exit %d:\n%s", code, out)
	}
	var rep struct {
		Findings []struct {
			DetectionID string `json:"DetectionID"`
		} `json:"findings"`
	}
	if err := json.Unmarshal([]byte(out[strings.Index(out, "{"):]), &rep); err != nil {
		t.Fatalf("%v:\n%s", err, out)
	}
	n := 0
	for _, f := range rep.Findings {
		if f.DetectionID == "CG-POS-028" {
			n++
		}
	}
	if n < 5 {
		t.Fatalf("%d CG-POS-028 findings in JSON:\n%s", n, out)
	}
}
