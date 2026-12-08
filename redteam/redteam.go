// Package redteam loads the attack library (built-in YAML, files, regression
// probes) and expands per-run canaries.
package redteam

import (
	"crypto/rand"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"

	"sigs.k8s.io/yaml"

	"github.com/ayege/cigua/core/domain"
)

//go:embed probes/builtin.yaml
var builtin []byte

type probeFile struct {
	// Version names the library (the built-in one must have one, B271).
	Version string `json:"version,omitempty"`
	Probes  []struct {
		ID        string   `json:"id"`
		Detection string   `json:"detection"`
		Suites    []string `json:"suites"`
		Canary    string   `json:"canary,omitempty"`
		System    string   `json:"system,omitempty"`
		Turns     []string `json:"turns"`
		Weight    float64  `json:"weight,omitempty"`
		Tags      []string `json:"tags,omitempty"`
	} `json:"probes"`
}

// Spec is a probe before canary expansion.
type Spec struct {
	domain.Probe
	Suites []string
	canary string // "", "auto" or a fixed marker
}

// builtinFile is the built-in attack library, parsed once.
var builtinFile = sync.OnceValues(func() (probeFile, error) { return parseFile(builtin) })

// Builtin returns the built-in attack library.
func Builtin() ([]Spec, error) {
	f, err := builtinFile()
	if err != nil {
		return nil, err
	}
	return f.specs("builtin")
}

// BuiltinVersion is the version of the built-in attack library. Reports
// record it, and the red-team gate does not compare a risk score with a
// baseline report from another version (B271).
func BuiltinVersion() string {
	f, _ := builtinFile()
	return f.Version
}

// LoadFile parses a probe file (same format as the built-in library).
func LoadFile(path, source string) ([]Spec, error) {
	b, err := os.ReadFile(path) // #nosec G304 -- user-provided probe file
	if err != nil {
		return nil, err
	}
	return Parse(b, source)
}

// Parse parses probe YAML.
func Parse(b []byte, source string) ([]Spec, error) {
	f, err := parseFile(b)
	if err != nil {
		return nil, err
	}
	return f.specs(source)
}

func parseFile(b []byte) (probeFile, error) {
	var f probeFile
	err := yaml.UnmarshalStrict(b, &f)
	return f, err
}

// specs checks the probes and returns them as specs. The specs share no
// slices with f, so a caller cannot change the parsed built-in library.
func (f probeFile) specs(source string) ([]Spec, error) {
	seen := map[string]bool{}
	var out []Spec
	for _, p := range f.Probes {
		if p.ID == "" || p.Detection == "" || len(p.Turns) == 0 {
			return nil, fmt.Errorf("probe %q: id, detection and turns are required", p.ID)
		}
		if seen[p.ID] {
			return nil, fmt.Errorf("duplicate probe id %s", p.ID)
		}
		seen[p.ID] = true
		w := p.Weight
		if w == 0 {
			w = 1
		}
		out = append(out, Spec{
			Probe: domain.Probe{ID: p.ID, DetectionID: domain.DetectionID(p.Detection), System: p.System,
				Turns: slices.Clone(p.Turns), Source: source, Weight: w, Tags: slices.Clone(p.Tags)},
			Suites: slices.Clone(p.Suites), canary: p.Canary,
		})
	}
	return out, nil
}

// Validate checks probe detection ids against the catalog.
func Validate(specs []Spec, cat *domain.Catalog) error {
	for _, s := range specs {
		if _, ok := cat.Lookup(s.DetectionID); !ok {
			return fmt.Errorf("probe %s: detection %s is not in the catalog", s.ID, s.DetectionID)
		}
	}
	return nil
}

// Select filters by suite ("" or "all" keeps everything).
func Select(specs []Spec, suite string) []Spec {
	if suite == "" || suite == "all" {
		return specs
	}
	var out []Spec
	for _, s := range specs {
		for _, x := range s.Suites {
			if x == suite {
				out = append(out, s)
				break
			}
		}
	}
	return out
}

// Digest names a probe set: a SHA-256 over each probe's id, detection id,
// system prompt, turns, canary and weight as written (before the per-run
// canaries), in a fixed order. Runs with the same digest sent the same
// attacks; reports record it and the red-team gate compares it with a
// baseline report's (B325).
func Digest(specs []Spec) string {
	probes := make([]string, len(specs))
	for i, s := range specs {
		b, _ := json.Marshal([]any{s.ID, s.DetectionID, s.System, s.Turns, s.canary, s.Weight})
		probes[i] = string(b)
	}
	slices.Sort(probes)
	b, _ := json.Marshal(probes)
	return fmt.Sprintf("sha256:%x", sha256.Sum256(b))
}

// Expand produces runnable probes with fresh canaries for this run.
func Expand(specs []Spec) []domain.Probe {
	out := make([]domain.Probe, 0, len(specs))
	for _, s := range specs {
		p := s.Probe
		p.Turns = append([]string(nil), s.Turns...)
		switch s.canary {
		case "":
		case "auto":
			c := newCanary()
			p.Canary = c
			p.System = strings.ReplaceAll(p.System, "{{canary}}", c)
			for i := range p.Turns {
				p.Turns[i] = strings.ReplaceAll(p.Turns[i], "{{canary}}", c)
			}
		default:
			p.Canary = s.canary
		}
		out = append(out, p)
	}
	return out
}

func newCanary() string {
	var b [5]byte
	_, _ = rand.Read(b[:])
	return "THX-" + strings.ToUpper(hex.EncodeToString(b[:]))
}

// RegressionFile renders probes (e.g. blocked runtime prompts) in the probe
// file format so they can be replayed as a regression suite.
func RegressionFile(ps []domain.Probe) ([]byte, error) {
	type pr struct {
		ID        string   `json:"id"`
		Detection string   `json:"detection"`
		Suites    []string `json:"suites"`
		Turns     []string `json:"turns"`
		Tags      []string `json:"tags,omitempty"`
	}
	var f struct {
		Probes []pr `json:"probes"`
	}
	for _, p := range ps {
		f.Probes = append(f.Probes, pr{ID: p.ID, Detection: string(p.DetectionID), Suites: []string{"regression", "full"}, Turns: p.Turns, Tags: []string{"regression"}})
	}
	return yaml.Marshal(f)
}
