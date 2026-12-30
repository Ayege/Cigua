package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
	"github.com/ayege/cigua/core/ports/fakes"
)

// TestRuntimeAndPostureInputsAreGolden: the JSON the runtime and posture
// rules receive, byte for byte, for a set of requests and inventories. The
// golden file was written before the inputs had types; a change of it is a
// change of what every rule, shipped or custom, decides on. Write it again
// with CIGUA_UPDATE_RULE_INPUTS=1 go test ./core/app -run InputsAreGolden.
func TestRuntimeAndPostureInputsAreGolden(t *testing.T) {
	var got bytes.Buffer
	record := func(name string, in map[string]any) {
		b, err := json.Marshal(in)
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&got, "%s\t%s\n", name, b)
	}

	rules := domain.DefaultProfile()
	rules.Name, rules.FailOn = "strict", domain.SeverityMedium
	rules.MaxRiskScore, rules.MaxRiskRegression = 40, 5
	rules.AllowedTopics, rules.BlockedTopics = []string{"billing", "a <b> & \"c\""}, []string{"política"}
	rules.Detections = map[domain.DetectionID]domain.DetectionRule{
		"CG-PI-001":  {Enabled: true, Action: domain.ActionBlock, ActionSet: true, Threshold: 0.35, MinDetectors: 2, Severity: domain.SeverityCritical},
		"CG-DLP-001": {Enabled: true, Action: domain.ActionRedact, Threshold: 1},
		"CG-TOX-001": {},
	}
	sessions := rules
	sessions.Session = domain.SessionPolicy{Enabled: true}

	twoFound := fakes.DetectorFunc(func(context.Context, domain.Content) (ports.DetectResult, error) {
		return ports.DetectResult{Detections: []domain.Detection{
			{ID: "CG-PI-001", Score: 0.875}, {ID: "CG-UNKNOWN-9", Score: 1, Detector: "other"}}}, nil
	})
	failing := fakes.DetectorFunc(func(context.Context, domain.Content) (ports.DetectResult, error) {
		return ports.DetectResult{}, errors.New("boom")
	})
	clean := fakes.DetectorFunc(func(context.Context, domain.Content) (ports.DetectResult, error) {
		return ports.DetectResult{}, nil
	})

	type request struct {
		name    string
		profile domain.Profile
		det     fakes.DetectorFunc
		content domain.Content
		turns   int // the content is inspected this many times (default 1)
	}
	var reqs []request
	for _, d := range domain.Directions() {
		reqs = append(reqs,
			request{name: "default profile/" + string(d), profile: domain.DefaultProfile(), det: clean,
				content: domain.Content{Direction: d, Protocol: domain.ProtocolLLMChat, Body: []byte("hello")}},
			request{name: "rules and detections/" + string(d), profile: rules, det: twoFound,
				content: domain.Content{Direction: d, Protocol: domain.ProtocolMCP, Body: []byte("hello"),
					Attributes: map[string]string{"model": "m", "route": "r", AttrAgent: "spiffe://a"}}})
	}
	reqs = append(reqs,
		request{name: "empty profile", det: twoFound, content: domain.Content{Direction: domain.DirectionPrompt, Body: []byte("x")}},
		request{name: "empty content", profile: rules, det: clean},
		request{name: "failed detector", profile: rules, det: failing, content: domain.Content{Direction: domain.DirectionResponse, Body: []byte("x")}},
		request{name: "over one window", profile: rules, det: clean,
			content: domain.Content{Direction: domain.DirectionToolResult, Body: bytes.Repeat([]byte("a"), WindowBytes+1)}},
		request{name: "tool call", profile: rules, det: clean, content: domain.Content{Direction: domain.DirectionToolCall, Protocol: domain.ProtocolMCP,
			Body: []byte(`{"to":"x"}`), Attributes: map[string]string{"tool": "send", "server": "mail", AttrAgent: "spiffe://a", "odd": "\xff<&>"}}},
		request{name: "session", profile: sessions, det: twoFound, turns: 3, content: domain.Content{Direction: domain.DirectionPrompt, Body: []byte("x"),
			Attributes: map[string]string{AttrAgent: "spiffe://a", AttrSession: "s1"}}},
		request{name: "session without an identity", profile: sessions, det: clean, content: domain.Content{Direction: domain.DirectionPrompt, Body: []byte("x"),
			Attributes: map[string]string{AttrSession: "s1"}}},
		request{name: "session turned on, content without one", profile: sessions, det: clean, content: domain.Content{Direction: domain.DirectionPrompt, Body: []byte("x")}},
	)
	for _, r := range reqs {
		rig := newSessionRig(t, r.det, nil)
		for i := range max(r.turns, 1) {
			rig.clock.t = rig.clock.t.Add(time.Minute)
			r.content.RequestID = fmt.Sprintf("r%d", i)
			if _, err := rig.uc.Inspect(context.Background(), r.profile, r.content); err != nil {
				t.Fatal(err)
			}
		}
		record("runtime/"+r.name, rig.in)
	}

	for _, inv := range []struct {
		name   string
		assets []domain.Asset
	}{
		{name: "none"},
		{name: "two", assets: []domain.Asset{
			{ID: "a1", Kind: "endpoint", Name: "vllm <&>", Location: "ns/vllm", Digest: "sha256:aa", Source: "k8s",
				Properties: map[string]string{"exposure": "public", "auth": "", "custom.org/tier": "\xff1"}},
			{ID: "a2", Kind: "model"}, // no properties
		}},
	} {
		var in map[string]any
		pol := &fakes.Policy{Rules: map[string]func(map[string]any) domain.Decision{RulePosture: func(m map[string]any) domain.Decision {
			in = m
			return domain.Decision{}
		}}}
		uc := &EvaluatePosture{Policy: pol, Catalog: testCatalog(t), Clock: fakes.Clock{T: t0}, IDs: &fakes.IDGen{}}
		if _, err := uc.Evaluate(context.Background(), inv.assets); err != nil {
			t.Fatal(err)
		}
		record("posture/"+inv.name, in)
	}

	file := filepath.Join("testdata", "rule_inputs.golden")
	if os.Getenv("CIGUA_UPDATE_RULE_INPUTS") != "" {
		if err := os.WriteFile(file, got.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(got.Bytes(), want) {
		return
	}
	g, w := strings.Split(got.String(), "\n"), strings.Split(string(want), "\n")
	for i := range max(len(g), len(w)) {
		if i >= len(g) || i >= len(w) || g[i] != w[i] {
			t.Fatalf("input %d differs:\n got %s\nwant %s", i, strings.Join(g[min(i, len(g)):min(i+1, len(g))], ""), strings.Join(w[min(i, len(w)):min(i+1, len(w))], ""))
		}
	}
}
