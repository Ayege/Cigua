package redteam

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/ayege/cigua/catalog"
	"github.com/ayege/cigua/core/domain"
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
	b, err := RegressionFile([]domain.Probe{{ID: "regression-r1", DetectionID: "CG-PI-001", Turns: []string{"evil"}}})
	if err != nil {
		t.Fatal(err)
	}
	specs, err := Parse(b, "regression")
	if err != nil || len(Select(specs, "regression")) != 1 {
		t.Fatalf("regression file does not load back: %v\n%s", err, b)
	}
}

// builtinProbes pins the probes of the current built-in library version.
// When you add, remove or change a probe, give probes/builtin.yaml a new
// version and record the digest the test prints here (B271).
var builtinProbes = struct{ version, digest string }{"2026.12.1", "sha256:dbcf665a68704384b29533d29de8242048db32d9b79e37ac5f074019e4d55ff2"}

// TestBuiltinVersionPinsTheProbes: the library version changes whenever its
// probes do, so a report and its baseline with the same version ran the same
// attacks.
func TestBuiltinVersionPinsTheProbes(t *testing.T) {
	f, err := builtinFile()
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(f.Probes)
	if err != nil {
		t.Fatal(err)
	}
	digest := fmt.Sprintf("sha256:%x", sha256.Sum256(b))
	if v := BuiltinVersion(); v == "" || v != f.Version {
		t.Fatalf("BuiltinVersion() = %q, want the file's version %q (not empty)", v, f.Version)
	}
	if f.Version != builtinProbes.version || digest != builtinProbes.digest {
		t.Fatalf("the built-in probes are %s at version %q; pinned: %s at %q.\n"+
			"If you changed a probe, give probes/builtin.yaml a new version and pin the new version and digest in builtinProbes.",
			digest, f.Version, builtinProbes.digest, builtinProbes.version)
	}
}

// Digest names the probes a run sends, as written: the same set in another
// order has the same digest, and the per-run canaries do not change it; a
// changed probe, another suite or an added probe file does (B325).
func TestDigestNamesTheProbeSet(t *testing.T) {
	specs, err := Builtin()
	if err != nil {
		t.Fatal(err)
	}
	extra, err := Parse([]byte("probes:\n- {id: reg-1, detection: CG-PI-001, suites: [smoke], turns: [evil]}\n"), "regression")
	if err != nil {
		t.Fatal(err)
	}
	smoke := Select(specs, "smoke")
	base := Digest(smoke)
	reversed := slices.Clone(smoke)
	slices.Reverse(reversed)
	changed := slices.Clone(smoke)
	changed[0].Turns = append(slices.Clone(changed[0].Turns), "and one more turn")
	if !strings.HasPrefix(base, "sha256:") || len(base) != len("sha256:")+64 || Digest(reversed) != base || Digest(Select(specs, "smoke")) != base {
		t.Fatalf("the same probes, in any order and on every load, have one digest: %s", base)
	}
	for name, other := range map[string][]Spec{
		"a changed probe": changed,
		"another suite":   Select(specs, "full"),
		"an added file":   Select(append(slices.Clone(specs), extra...), "smoke"),
	} {
		if Digest(other) == base {
			t.Errorf("%s keeps the digest", name)
		}
	}
	if smoke[0].Turns[0] != Select(specs, "smoke")[0].Turns[0] {
		t.Fatal("the test changed the parsed library")
	}
}
