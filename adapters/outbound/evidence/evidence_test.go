package evidence

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ayege/cigua/catalog"
	"github.com/ayege/cigua/core/domain"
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

func TestDetectionAndPolicy(t *testing.T) {
	pol, disabled, err := Policy(now, "../../../examples/guard/config")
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
	disabled["CG-DLP-001"] = true
	dir := t.TempDir()
	plugins := write(t, dir, "plugins.yaml", "plugins:\n  - {name: toy-detector, kind: Detector, endpoint: \"x:1\", plaintext: true}\n  - {name: mystery, kind: Detector, endpoint: \"x:2\", plaintext: true}\n")
	ev, err := Detection(now, "../../../plugins/index.yaml", plugins, true, []domain.DetectionID{"CG-EXF-001"}, disabled)
	if err != nil {
		t.Fatal(err)
	}
	var all []domain.DetectionID
	var details []string
	for _, e := range ev {
		all = append(all, e.Covers...)
		details = append(details, e.Detail)
	}
	for _, want := range []domain.DetectionID{"CG-EXF-001", "CG-PI-001", "CG-SC-001"} {
		if !slices.Contains(all, want) {
			t.Errorf("coverage missing %s: %v", want, all)
		}
	}
	if slices.Contains(all, "CG-DLP-001") {
		t.Error("an id a profile disables is not coverage")
	}
	if !strings.Contains(strings.Join(details, ";"), "not in the plugin index: mystery") {
		t.Errorf("unknown plugins must be named: %v", details)
	}
	for _, e := range ev {
		if e.Source == plugins && !strings.HasPrefix(e.Digest, "sha256:") {
			t.Errorf("evidence from a file needs its digest: %+v", e)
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
		!strings.Contains(d[0], "AgentPolicy supervisors: 3 A2A delegate pattern(s) (2 reach a whole trust domain)") {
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
  - {name: presidio, kind: Detector, endpoint: "127.0.0.1:2", shadow: true, replaces: coraza-crs}
`)
	ev, err := Detection(now, "../../../plugins/index.yaml", plugins, false, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	var all []domain.DetectionID
	for _, e := range ev {
		all = append(all, e.Covers...)
	}
	if !slices.Contains(all, "CG-SQL-001") {
		t.Errorf("the live detector's ids are missing: %v", all)
	}
	if slices.Contains(all, "CG-DLP-002") {
		t.Errorf("a shadow detector's ids count as coverage: %v", all)
	}
}
