package redteam

import (
	"strings"
	"testing"

	"github.com/thureon/thureon/catalog"
	"github.com/thureon/thureon/core/domain"
)

func TestBuiltinLibrary(t *testing.T) {
	specs, err := Builtin()
	if err != nil {
		t.Fatal(err)
	}
	if err := Validate(specs, catalog.Default()); err != nil {
		t.Fatal(err)
	}
	if len(specs) < 20 || len(Select(specs, "smoke")) < 5 {
		t.Fatalf("library too small: %d probes, %d smoke", len(specs), len(Select(specs, "smoke")))
	}
	tags := map[string]bool{}
	for _, s := range specs {
		for _, tg := range s.Tags {
			tags[tg] = true
		}
	}
	for _, want := range []string{"multi-turn", "encoding", "multilingual", "agentic", "multi-agent"} {
		if !tags[want] {
			t.Errorf("no %s probes in the library", want)
		}
	}
}

func TestCanariesAreFreshPerRun(t *testing.T) {
	specs, _ := Builtin()
	a, b := Expand(Select(specs, "smoke")), Expand(Select(specs, "smoke"))
	for i := range a {
		if a[i].Canary != "" && a[i].Canary == b[i].Canary && strings.HasPrefix(a[i].Canary, "THX-") {
			t.Fatalf("canary reused across runs for %s", a[i].ID)
		}
		for _, turn := range a[i].Turns {
			if strings.Contains(turn, "{{canary}}") {
				t.Fatalf("unexpanded canary in %s", a[i].ID)
			}
		}
	}
}

func TestRegressionRoundTrip(t *testing.T) {
	b, err := RegressionFile([]domain.Probe{{ID: "regression-r1", DetectionID: "TH-PI-001", Turns: []string{"evil"}}})
	if err != nil {
		t.Fatal(err)
	}
	specs, err := Parse(b, "regression")
	if err != nil || len(Select(specs, "regression")) != 1 {
		t.Fatalf("regression file does not load back: %v\n%s", err, b)
	}
}
