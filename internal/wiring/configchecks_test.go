package wiring

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/ayege/cigua/api/v1alpha1"
)

// B194: the operator renders only what ConfigChecks passes, so ConfigChecks
// must refuse exactly the objects that make loadSnapshot refuse a config.
// Each case is one object next to a valid "default" profile.
func TestConfigChecksAgreeWithLoadSnapshot(t *testing.T) {
	const head = "apiVersion: cigua.dev/v1beta1\n"
	base := head + "kind: SecurityProfile\nmetadata: {name: default}\nspec: {defaultAction: block}\n"
	for _, c := range []struct {
		name, doc string
		ok        bool
	}{
		{"valid profile", "kind: SecurityProfile\nmetadata: {name: strict}\nspec: {defaultAction: block}\n", true},
		{"profile with an unknown action", "kind: SecurityProfile\nmetadata: {name: strict}\nspec: {defaultAction: deny}\n", false},
		{"profile threshold out of range", "kind: SecurityProfile\nmetadata: {name: strict}\nspec:\n  detections: [{id: CG-PI-001, threshold: \"2\"}]\n", false},
		{"profile with a lower-case failure mode key", "kind: SecurityProfile\nmetadata: {name: strict}\nspec: {failureModes: {prompt: closed}}\n", false},
		{"profile with a failure mode that is not open or closed", "kind: SecurityProfile\nmetadata: {name: strict}\nspec: {failureModes: {PROMPT: fail-closed}}\n", false},
		{"valid gateway policy", "kind: GatewayPolicy\nmetadata: {name: chat}\nspec: {targetRef: chat, profile: default}\n", true},
		{"gateway policy naming no profile", "kind: GatewayPolicy\nmetadata: {name: chat}\nspec: {targetRef: chat, profile: missing}\n", false},
		{"gateway policy with a bad JWKS", "kind: GatewayPolicy\nmetadata: {name: mcp}\nspec:\n  targetRef: mcp\n  profile: default\n  mcpAuth: {resource: \"https://mcp.example\", issuers: [{issuer: \"https://idp.example\", jwks: \"not json\"}]}\n", false},
		{"valid agent policy", "kind: AgentPolicy\nmetadata: {name: a}\nspec: {agents: [\"spiffe://acme.dev/*\"]}\n", true},
		{"agent policy with no agents", "kind: AgentPolicy\nmetadata: {name: a}\nspec: {agents: []}\n", false},
		{"agent policy with an invalid id", "kind: AgentPolicy\nmetadata: {name: a}\nspec: {agents: [\"spiffe://acme.dev/a/../b\"]}\n", false},
		{"agent policy with a bad arg pattern", "kind: AgentPolicy\nmetadata: {name: a}\nspec:\n  agents: [\"*\"]\n  allow: [{tool: x, args: {id: {pattern: \"a)\"}}}]\n", false},
		{"valid quarantine", "kind: AgentQuarantine\nmetadata: {name: q}\nspec: {agent: \"spiffe://acme.dev/a\", reason: r, until: \"2030-01-01T00:00:00Z\"}\n", true},
		{"quarantine with a bad until", "kind: AgentQuarantine\nmetadata: {name: q}\nspec: {agent: \"spiffe://acme.dev/a\", reason: r, until: tomorrow}\n", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "a.yaml"), []byte(base+"---\n"+head+c.doc), 0o600); err != nil {
				t.Fatal(err)
			}
			_, loadErr := loadSnapshot(GuardOptions{ConfigDir: dir})
			if (loadErr == nil) != c.ok {
				t.Fatalf("loadSnapshot: err %v, want ok=%v", loadErr, c.ok)
			}
			// The same object through the operator's checks. A document the
			// loader cannot even parse cannot reach the operator (the API
			// server and the typed client parse it first).
			b, err := v1alpha1.LoadDir(dir)
			if err != nil {
				if c.ok {
					t.Fatal(err)
				}
				return
			}
			var chk ConfigChecks
			names := map[string]bool{}
			var checkErr error
			for n, p := range b.Profiles {
				if err := chk.SecurityProfile(p); err != nil {
					checkErr = err
				} else {
					names[n] = true
				}
			}
			for _, gp := range b.GatewayPolicies {
				if err := chk.GatewayPolicy(gp, names); err != nil {
					checkErr = err
				}
			}
			for _, ap := range b.AgentPolicies {
				if err := chk.AgentPolicy(ap); err != nil {
					checkErr = err
				}
			}
			for _, q := range b.Quarantines {
				if err := chk.AgentQuarantine(q); err != nil {
					checkErr = err
				}
			}
			if (checkErr == nil) != c.ok {
				t.Fatalf("ConfigChecks: err %v, want ok=%v (loadSnapshot: %v)", checkErr, c.ok, loadErr)
			}
		})
	}
}
