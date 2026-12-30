package systemcard

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/ayege/cigua/core/domain"
)

func card() domain.SystemCard {
	return domain.SystemCard{Name: "support-bot", Version: "1.4", Kind: "endpoint", Generated: time.Unix(0, 0), Disclaimer: domain.ComplianceDisclaimer,
		Register:   &domain.RegisterEntry{Owner: "ml-team", Purpose: "customer support | triage", RiskTier: "high", ApprovedBy: "ciso", DataCategories: []string{"personal"}},
		Components: []domain.CardComponent{{Type: "machine-learning-model", Name: "llama-guard", Version: "3", Hashes: []string{"sha256:ab"}}},
		Scorecards: []domain.CardScore{{Detector: "coraza-crs", Version: "0.2.0", Suite: "seed", ID: "CG-SQL-001", Precision: 1, Recall: 0.9, Samples: 6}},
		RedTeam:    []domain.CardRedTeam{{Campaign: "nightly", Suite: "smoke", Risk: 12, Attempted: 24, Succeeded: 2, Errored: 3, Library: "lib|9", Passed: true}},
		Posture:    []string{"CG-POS-009 image not pinned by digest"}}
}

func TestMarkdownAndJSON(t *testing.T) {
	m := Markdown(card())
	for _, want := range []string{"# System card: support-bot 1.4", "customer support \\| triage", "CG-SQL-001", "| nightly | smoke | 12 | 2 / 24 | 3 | lib\\|9 | passed |", domain.ComplianceDisclaimer} {
		if !strings.Contains(m, want) {
			t.Errorf("markdown missing %q:\n%s", want, m)
		}
	}
	b, err := JSON(card())
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"errored": 3`, `"library_version": "lib|9"`} {
		if !strings.Contains(string(b), want) {
			t.Errorf("json missing %q: %s", want, b)
		}
	}
	var v map[string]any
	if json.Unmarshal(b, &v) != nil || v["register"].(map[string]any)["risk_tier"] != "high" || len(v["documentation_gaps"].([]any)) != 0 {
		t.Fatalf("json: %s", b)
	}
	if regexp.MustCompile(`(?i)compliant`).MatchString(m + string(b)) {
		t.Fatal("system cards must never claim conformity")
	}
}

func TestGapsAreNamed(t *testing.T) {
	g := Gaps(domain.SystemCard{Name: "x"})
	if len(g) != 4 {
		t.Fatalf("an empty card must name 4 gaps, got %v", g)
	}
	m := Markdown(domain.SystemCard{Name: "x", Register: &domain.RegisterEntry{Owner: "a"}})
	if !strings.Contains(m, "**missing**") || !strings.Contains(m, "register entry missing purpose") {
		t.Fatalf("missing register fields must be visible:\n%s", m)
	}
}
