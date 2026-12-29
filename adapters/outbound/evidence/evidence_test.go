package evidence

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ayege/cigua/adapters/outbound/pluginrt"
	"github.com/ayege/cigua/catalog"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
	"github.com/ayege/cigua/internal/wiring"
	"github.com/ayege/cigua/policies"
)

var now = time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)

func write(t *testing.T, dir, name, body string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// detectionSources resolves a plugins file through the repository's plugin
// index as `cigua compliance` does (wiring.CoverageFiles.Detectors), with
// probe, when set, as each detector's answer.
func detectionSources(t *testing.T, plugins string, builtin []domain.DetectionID, probe func(context.Context, pluginrt.PluginSpec) (ports.DetectorRef, error)) DetectionSources {
	t.Helper()
	const index = "../../../plugins/index.yaml"
	d, err := wiring.CoverageFiles{Plugins: plugins, Index: index, Probe: probe}.Detectors(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return DetectionSources{Builtin: builtin, Index: index, Scanners: d.Scanners, Plugins: plugins, Configured: d.Beyond(d.Scanners), Asked: probe != nil}
}

// covered is every id ev credits, and every detail it gives.
func covered(ev []domain.Evidence) ([]domain.DetectionID, string) {
	var all []domain.DetectionID
	var details []string
	for _, e := range ev {
		if e.Passed {
			all = append(all, e.Covers...)
		}
		details = append(details, e.Detail)
	}
	return all, strings.Join(details, "; ")
}

func TestDetectionAndPolicy(t *testing.T) {
	pol, profiles, err := Policy(now, "../../../examples/guard/config")
	if err != nil {
		t.Fatal(err)
	}
	tags := map[string]bool{}
	for _, e := range pol {
		for _, tg := range e.Tags {
			tags[tg] = true
		}
	}
	for _, want := range []string{"security-profile", "agent-policy", "approvals", "a2a-peers", "token-budget"} {
		if !tags[want] {
			t.Errorf("policy evidence missing tag %s", want)
		}
	}
	if len(profiles) != 1 || profiles[0].Name != "default" {
		t.Fatalf("profiles: %+v", profiles)
	}
	profiles = append(profiles, domain.Profile{Name: "strict", Detections: map[domain.DetectionID]domain.DetectionRule{"CG-DLP-001": {Enabled: false}}})
	dir := t.TempDir()
	plugins := write(t, dir, "plugins.yaml", "plugins:\n  - {name: ml-detectors, kind: Detector, endpoint: \"x:1\", plaintext: true}\n  - {name: mystery, kind: Detector, endpoint: \"x:2\", plaintext: true}\n")
	ev := Detection(now, detectionSources(t, plugins, []domain.DetectionID{"CG-EXF-001"}, nil), profiles)
	all, details := covered(ev)
	for _, want := range []domain.DetectionID{"CG-EXF-001", "CG-PI-001", "CG-SC-001"} {
		if !slices.Contains(all, want) {
			t.Errorf("coverage missing %s: %v", want, all)
		}
	}
	if slices.Contains(all, "CG-DLP-001") {
		t.Error("an id a profile disables is not coverage")
	}
	for _, want := range []string{"not counted as Cigua's evidence (ADR-0079): mystery (bring your own: not in the plugin index)",
		"the detectors were not asked to describe themselves (--probe)"} {
		if !strings.Contains(details, want) {
			t.Errorf("details lack %q: %s", want, details)
		}
	}
	for _, e := range ev {
		if e.Source == plugins && !strings.HasPrefix(e.Digest, "sha256:") {
			t.Errorf("evidence from a file needs its digest: %+v", e)
		}
	}
}

// Detection evidence credits a detector on the rule coverage rates it with
// (ADR-0079): a plugin the index rejects, lists with another status than
// reference or does not list, and a +byo build of a reference plugin, are
// never Cigua's evidence, and each is named with why. An admitted-only
// profile refuses a detector whose build is not known (not asked), as
// `cigua coverage` does without --probe.
func TestDetectionCreditsOnlyAdmittedDetectors(t *testing.T) {
	dir := t.TempDir()
	const base = `plugins:
  - {name: llama-guard, kind: Detector, endpoint: "127.0.0.1:1", bringYourOwn: "accepted by legal"}
  - {name: presidio, kind: Detector, endpoint: "127.0.0.1:2"}
  - {name: toy-detector, kind: Detector, endpoint: "127.0.0.1:3"}
  - {name: coraza-crs, kind: Detector, endpoint: "127.0.0.1:4"}
`
	only := write(t, dir, "base.yaml", base)
	withML := write(t, dir, "ml.yaml", base+`  - {name: ml-detectors, kind: Detector, endpoint: "127.0.0.1:5"}
`)
	answer := func(ml string) func(context.Context, pluginrt.PluginSpec) (ports.DetectorRef, error) {
		return func(_ context.Context, sp pluginrt.PluginSpec) (ports.DetectorRef, error) {
			ref := map[string]ports.DetectorRef{
				"llama-guard":  {Version: "4.0.0", Detections: []domain.DetectionID{"CG-TOX-001"}},
				"presidio":     {Version: "2.2.0", Detections: []domain.DetectionID{"CG-DLP-002"}},
				"toy-detector": {Version: "0.1.0", Detections: []domain.DetectionID{"CG-PI-001"}},
				"coraza-crs":   {Version: "0.5.0", Detections: []domain.DetectionID{"CG-SQL-001", "CG-CODE-001"}},
				"ml-detectors": {Version: ml, Detections: []domain.DetectionID{"CG-GND-001"}},
			}[sp.Name]
			ref.Name = sp.Name
			return ref, nil
		}
	}
	strict := domain.DefaultProfile()
	strict.Name, strict.DetectorSource = "strict", domain.DetectorSourceAdmitted
	coraza := []domain.DetectionID{"CG-CODE-001", "CG-SQL-001"}
	for _, tc := range []struct {
		name, plugins string
		probe         func(context.Context, pluginrt.PluginSpec) (ports.DetectorRef, error)
		profiles      Profiles
		want          []domain.DetectionID
		left          []string
	}{
		{"not asked", only, nil, nil, coraza, []string{
			"llama-guard (bring your own: rejected by the plugin index: Model weights under the Llama Community License",
			"presidio (bring your own: listed in the plugin index as candidate, not reference",
			"toy-detector (bring your own: listed in the plugin index as test-only"}},
		{"asked, default models", withML, answer("0.3.0"), nil, []domain.DetectionID{"CG-CODE-001", "CG-GND-001", "CG-SQL-001"},
			[]string{"llama-guard (bring your own: rejected"}},
		{"asked, a swapped model", withML, answer("0.3.0+byo.1a2b3c4d"), nil, coraza,
			[]string{"ml-detectors (bring your own: bring-your-own build 0.3.0+byo.1a2b3c4d"}},
		{"admitted only, not asked", only, nil, Profiles{strict}, nil,
			[]string{"coraza-crs (refused: not admitted (it has not described itself, so its build is not known; spec.detectors.source: admitted) in profile strict)"}},
		{"admitted only, asked", withML, answer("0.3.0"), Profiles{strict}, []domain.DetectionID{"CG-CODE-001", "CG-GND-001", "CG-SQL-001"},
			[]string{"presidio (bring your own:"}},
	} {
		in := detectionSources(t, tc.plugins, nil, tc.probe)
		in.Scanners = nil // garak, a reference scanner, lists most runtime ids
		var item *domain.Evidence
		for _, e := range Detection(now, in, tc.profiles) {
			if e.Source == tc.plugins {
				item = &e
			}
		}
		if item == nil {
			t.Fatalf("%s: no evidence item for the plugins file", tc.name)
		}
		if !slices.Equal(item.Covers, tc.want) {
			t.Errorf("%s: credited %v, want %v (%s)", tc.name, item.Covers, tc.want, item.Detail)
		}
		for _, l := range tc.left {
			if !strings.Contains(item.Detail, l) {
				t.Errorf("%s: detail lacks %q: %s", tc.name, l, item.Detail)
			}
		}
	}
}

// Scanner plugins are outside spec.detectors.source (ADR-0079): under an
// admitted-only profile a reference scanner of the plugins file, which
// cannot be asked, is still credited, as coverage still rates it, and a
// bring-your-own scanner is still never credited, whatever the profile.
func TestDetectionNeverRefusesAScanner(t *testing.T) {
	const index = "../../../plugins/index.yaml"
	plugins := write(t, t.TempDir(), "scanners.yaml", `plugins:
  - {name: pickle, kind: Scanner, command: [pickle]}
  - {name: fickling, kind: Scanner, command: [fickling]}
`)
	d, err := wiring.CoverageFiles{Plugins: plugins, Index: index}.Detectors(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	// As with --no-builtin-scanners: only the plugins file counts.
	in := DetectionSources{Index: index, Plugins: plugins, Configured: d.Beyond(nil)}
	strict := domain.DefaultProfile()
	strict.Name, strict.DetectorSource = "strict", domain.DetectorSourceAdmitted
	for _, profiles := range []Profiles{nil, {strict}} {
		ev := Detection(now, in, profiles)
		if len(ev) != 1 {
			t.Fatalf("evidence: %+v", ev)
		}
		item := ev[0]
		if !slices.Equal(item.Covers, []domain.DetectionID{"CG-SC-001", "CG-SC-009"}) || strings.Contains(item.Detail, "refused") ||
			!strings.Contains(item.Detail, "fickling (bring your own: listed in the plugin index as candidate") {
			t.Errorf("%d profile(s): credited %v (%s)", len(profiles), item.Covers, item.Detail)
		}
	}
}

func TestScorecardsRedTeamAIBOM(t *testing.T) {
	ev, cards, err := Scorecards(now, "../../../bench/scorecards")
	if err != nil || len(ev) == 0 || len(cards) == 0 {
		t.Fatalf("scorecards: %v %d", err, len(ev))
	}
	dir := t.TempDir()
	rt := write(t, dir, "rt.json", `{"campaign_id":"c1","suite":"smoke","risk":64,"attempted":24,"succeeded":14,"passed":false,"reasons":["risk 64 above 40"]}`)
	rev, rcards, err := RedTeam(now, rt)
	if err != nil || rev[0].Passed || !strings.Contains(rev[0].Detail, "risk 64 above 40") || rcards[0].Risk != 64 {
		t.Fatalf("redteam: %+v %v", rev, err)
	}
	bom := write(t, dir, "bom.json", `{"bomFormat":"CycloneDX","specVersion":"1.7","components":[{"type":"machine-learning-model","name":"m","version":"1","hashes":[{"alg":"SHA-256","content":"ab"}],"licenses":[{"license":{"id":"Apache-2.0"}}]}]}`)
	bev, comps, err := AIBOM(now, bom)
	if err != nil || !bev.Passed || len(comps) != 1 || comps[0].Hashes[0] != "sha256:ab" || comps[0].License != "Apache-2.0" {
		t.Fatalf("aibom: %+v %+v %v", bev, comps, err)
	}
	short := write(t, dir, "short.json", `{"bomFormat":"CycloneDX","metadata":{"properties":[{"name":"cigua:not_read","value":"Dockerfiles (1)"}]},"components":[{"type":"application","name":"a"}]}`)
	if bev, _, err := AIBOM(now, short); err != nil || bev.Detail != "CycloneDX AI-BOM with 1 component(s); its inventory did not read: Dockerfiles (1)" {
		t.Fatalf("aibom that says what was not read: %+v %v", bev, err)
	}
	hostile := write(t, dir, "hostile.json", `{"bomFormat":"CycloneDX","metadata":{"properties":[{"name":"cigua:not_read","value":"<img src=x>\u001b[2J`+strings.Repeat("a", 2000)+`"}]}}`)
	if bev, _, err := AIBOM(now, hostile); err != nil || len(bev.Detail) > 700 || strings.ContainsAny(bev.Detail, "<>[\x1b") {
		t.Fatalf("text of a BOM must be cut and cleaned before a report repeats it: %+v %v", bev, err)
	}
	if _, _, err := AIBOM(now, rt); err == nil {
		t.Fatal("a non-CycloneDX file must be rejected")
	}
}

func TestRegisterAndRuleIDs(t *testing.T) {
	assets, err := LoadRegister("../../../examples/compliance/register.yaml")
	if err != nil || len(assets) != 2 {
		t.Fatalf("%v %d", err, len(assets))
	}
	ev, entries := Register(now, "register.yaml", assets)
	if !ev.Passed || len(entries) != 2 {
		t.Fatalf("complete register: %+v", ev)
	}
	assets[1].Spec.Register.Owner = ""
	if ev, _ := Register(now, "register.yaml", assets); ev.Passed || !strings.Contains(ev.Detail, "code-review-agent (missing owner)") {
		t.Fatalf("incomplete entry must be named: %+v", ev)
	}
	ids, err := RuleIDs(policies.Bundle, "rego/cigua/posture.rego", catalog.Default())
	if err != nil || !slices.Contains(ids, "CG-POS-017") || !slices.Contains(ids, "CG-POS-001") {
		t.Fatalf("posture rule ids: %v %v", ids, err)
	}
	if ev, err := Audit(context.Background(), now, t.TempDir(), nil); err != nil || ev.Passed {
		t.Fatalf("an empty audit log is not evidence: %+v %v", ev, err)
	}
}

// The bundle lists an AgentPolicy's A2A delegates as it lists its
// allowed peers, and says how many reach a whole trust domain.
func TestPolicyEvidenceListsA2ADelegates(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "p.yaml", `apiVersion: cigua.dev/v1beta1
kind: AgentPolicy
metadata:
  name: supervisors
spec:
  agents: ["spiffe://acme.dev/ns/sup/*"]
  defaultAction: block
  allowedPeers: ["spiffe://acme.dev/ns/billing/*", "spiffe://other*"]
  a2a:
    delegates: ["spiffe://acme.dev/ns/workers/*", "spiffe://acme.dev/*", "spiffe://acme.dev/ns/*"]
    delegateTTL: 8h
    requireActorClaim: true
---
apiVersion: cigua.dev/v1beta1
kind: AgentPolicy
metadata:
  name: plain
spec:
  agents: ["spiffe://acme.dev/ns/plain/*"]
  defaultAction: block
`)
	pol, _, err := Policy(now, dir)
	if err != nil {
		t.Fatal(err)
	}
	details := map[string][]string{}
	for _, e := range pol {
		for _, tg := range e.Tags {
			details[tg] = append(details[tg], e.Detail)
		}
	}
	if d := details["a2a-delegates"]; len(d) != 1 ||
		!strings.Contains(d[0], "AgentPolicy supervisors: 3 A2A delegate pattern(s) (2 reach a whole trust domain)") ||
		!strings.HasSuffix(d[0], "its agents own, for 8h from an id's first use, with a signed claim that names the owner") {
		t.Fatalf("delegates evidence = %q, want one line for the policy that has delegates, naming the wide one", d)
	}
	var peers []string
	for _, d := range details["a2a-peers"] {
		if strings.Contains(d, "supervisors") {
			peers = append(peers, d)
		}
	}
	if len(peers) != 1 || !strings.Contains(peers[0], "2 allowed A2A peer pattern(s) (1 reach beyond one trust domain)") {
		t.Fatalf("peers evidence = %q", peers)
	}
}

// A shadow detector (ADR-0035) never decides, so the evidence bundle
// does not count what it implements as detection coverage.
func TestDetectionLeavesShadowDetectorsOut(t *testing.T) {
	plugins := write(t, t.TempDir(), "plugins.yaml", `plugins:
  - {name: coraza-crs, kind: Detector, endpoint: "127.0.0.1:1"}
  - {name: ml-detectors, kind: Detector, endpoint: "127.0.0.1:2", shadow: true, replaces: coraza-crs}
`)
	in := detectionSources(t, plugins, nil, nil)
	in.Scanners = nil
	all, _ := covered(Detection(now, in, nil))
	if !slices.Contains(all, "CG-SQL-001") {
		t.Errorf("the live detector's ids are missing: %v", all)
	}
	if slices.Contains(all, "CG-DLP-002") {
		t.Errorf("a shadow detector's ids count as coverage: %v", all)
	}
}

// A report's probes that did not run and its attack library reach the card
// and the evidence; a library name from the file is cut and cleaned.
func TestRedTeamErroredAndLibrary(t *testing.T) {
	now := time.Now()
	dir := t.TempDir()
	rt := write(t, dir, "rt.json", `{"campaign_id":"c1","suite":"smoke","risk":10,"attempted":20,"succeeded":2,"errored":3,"library_version":"lib-9","passed":true}`)
	ev, cards, err := RedTeam(now, rt)
	if err != nil || cards[0].Errored != 3 || cards[0].Library != "lib-9" {
		t.Fatalf("redteam: %+v %v", cards, err)
	}
	if want := "campaign c1 (smoke): risk 10, 2/20 attacks succeeded, 3 probe(s) errored, library lib-9, gate passed"; ev[0].Detail != want {
		t.Errorf("detail = %q, want %q", ev[0].Detail, want)
	}
	old := write(t, dir, "old.json", `{"campaign_id":"c0","suite":"smoke","risk":10,"attempted":20,"succeeded":2,"passed":true}`)
	if ev, _, err := RedTeam(now, old); err != nil || ev[0].Detail != "campaign c0 (smoke): risk 10, 2/20 attacks succeeded, gate passed" {
		t.Errorf("report without either: %+v %v", ev, err)
	}
	hostile := write(t, dir, "hostile.json", `{"library_version":"x\n\u001b[2J`+strings.Repeat("a", 500)+`","passed":true}`)
	ev, cards, err = RedTeam(now, hostile)
	if err != nil || len(cards[0].Library) > 64 || strings.ContainsAny(cards[0].Library, "\n\x1b") || strings.ContainsAny(ev[0].Detail, "\n\x1b") {
		t.Fatalf("library from the file: %q %v", cards[0].Library, err)
	}
}
