package containment

import (
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"sigs.k8s.io/yaml"

	"github.com/thureon/thureon/api/v1alpha1"
)

var update = flag.Bool("update", false, "rewrite golden files")

func policy(enforce bool) *v1alpha1.AgentPolicy {
	p := &v1alpha1.AgentPolicy{}
	p.Name = "support"
	p.Spec.Containment = &v1alpha1.Containment{
		Selector:      map[string]string{"app": "support-agent"},
		Egress:        []string{"10.0.0.0/8:443", "203.0.113.10/32"},
		WritablePaths: []string{"/tmp/", "/workspace/"},
		Exec:          []string{"/usr/bin/python3", "/usr/bin/git"},
		Enforce:       enforce,
	}
	return p
}

func golden(t *testing.T, name string, got []byte) {
	t.Helper()
	p := filepath.Join("testdata", name)
	if *update {
		if err := os.WriteFile(p, got, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("%v (run with -update)", err)
	}
	if string(want) != string(got) {
		t.Fatalf("%s changed:\n%s", name, got)
	}
}

func TestRenderGolden(t *testing.T) {
	for _, enforce := range []bool{false, true} {
		r, err := Render(policy(enforce), "agents")
		if err != nil {
			t.Fatal(err)
		}
		mode := "detect"
		if enforce {
			mode = "enforce"
		}
		golden(t, mode+".tracingpolicy.yaml", r.TracingPolicy)
		golden(t, mode+".falco.yaml", r.FalcoRules)
		if enforce {
			golden(t, "enforce.networkpolicy.yaml", r.NetworkPolicy)
		} else if r.NetworkPolicy != nil {
			t.Fatal("detection mode must not apply a NetworkPolicy")
		}
		var fr []map[string]any
		if err := yaml.Unmarshal(r.FalcoRules, &fr); err != nil || len(fr) != 4 {
			t.Fatalf("Falco rules must be valid YAML with a macro and 3 rules: %v %d", err, len(fr))
		}
	}
	r, _ := Render(policy(false), "agents")
	if strings.Contains(string(r.TracingPolicy), "Sigkill") {
		t.Fatal("detection mode must not kill")
	}
	r, _ = Render(policy(true), "agents")
	if strings.Count(string(r.TracingPolicy), "Sigkill") != 3 {
		t.Fatal("enforce mode kills on every violation")
	}
}

func TestRenderRejects(t *testing.T) {
	p := &v1alpha1.AgentPolicy{}
	if _, err := Render(p, "ns"); err == nil {
		t.Error("no containment")
	}
	p.Spec.Containment = &v1alpha1.Containment{}
	if _, err := Render(p, "ns"); err == nil {
		t.Error("no selector")
	}
	p.Spec.Containment = &v1alpha1.Containment{Selector: map[string]string{"a": "b"}, Exec: []string{"python"}}
	if _, err := Render(p, "ns"); err == nil {
		t.Error("relative exec path")
	}
}
