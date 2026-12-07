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
