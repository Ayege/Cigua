// Package systemcard renders AI system cards (Phase 20.5) as Markdown and
// JSON from the AI-BOM, Cigua Bench scorecards, red-team reports, posture
// findings and the register. Cards hold identifiers, versions, digests and
// metrics only, never prompts or content (SEC-09).
package systemcard

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/ayege/cigua/adapters/present/table"
	"github.com/ayege/cigua/core/domain"
)

type cardJSON struct {
	Name       string          `json:"name"`
	Version    string          `json:"version,omitempty"`
	Kind       string          `json:"kind,omitempty"`
	Register   *registerJSON   `json:"register,omitempty"`
	Components []componentJSON `json:"components"`
	Scorecards []scoreJSON     `json:"scorecards"`
	RedTeam    []redteamJSON   `json:"redteam"`
	Posture    []string        `json:"posture_findings"`
	Generated  time.Time       `json:"generated"`
	Disclaimer string          `json:"disclaimer"`
	Gaps       []string        `json:"documentation_gaps"`
}

type registerJSON struct {
	Owner          string   `json:"owner,omitempty"`
	Purpose        string   `json:"purpose,omitempty"`
	RiskTier       string   `json:"risk_tier,omitempty"`
	DataCategories []string `json:"data_categories,omitempty"`
	ApprovedBy     string   `json:"approved_by,omitempty"`
	ApprovedAt     string   `json:"approved_at,omitempty"`
	Controls       []string `json:"controls,omitempty"`
}

type componentJSON struct {
	Type     string   `json:"type"`
	Name     string   `json:"name"`
	Version  string   `json:"version,omitempty"`
	Supplier string   `json:"supplier,omitempty"`
	License  string   `json:"license,omitempty"`
	Hashes   []string `json:"hashes,omitempty"`
}

type scoreJSON struct {
	Detector  string  `json:"detector"`
	Version   string  `json:"version,omitempty"`
	Suite     string  `json:"suite"`
	ID        string  `json:"detection_id"`
	Precision float64 `json:"precision"`
	Recall    float64 `json:"recall"`
	FPR       float64 `json:"fpr"`
	// NoRecall and NoFPR mark a rate the suite does not measure.
	NoRecall bool `json:"no_recall,omitempty"`
	NoFPR    bool `json:"no_fpr,omitempty"`
	Samples  int  `json:"samples"`
}

type redteamJSON struct {
	Campaign  string    `json:"campaign,omitempty"`
	Target    string    `json:"target,omitempty"`
	Suite     string    `json:"suite,omitempty"`
	Risk      int       `json:"risk"`
	Attempted int       `json:"attempted"`
	Succeeded int       `json:"succeeded"`
	Errored   int       `json:"errored"`
	Library   string    `json:"library_version,omitempty"`
	Passed    bool      `json:"passed"`
	Finished  time.Time `json:"finished,omitempty"`
}

// Gaps lists the parts of a card that have no data, so a reviewer sees what
// is missing instead of an empty section.
func Gaps(c domain.SystemCard) []string {
	var g []string
	if c.Register == nil {
		g = append(g, "not in the AI system register")
	} else if m := c.Register.Missing(); len(m) > 0 {
		g = append(g, "register entry missing "+strings.Join(m, ", "))
	}
	if len(c.Components) == 0 {
		g = append(g, "no AI-BOM components")
	}
	if len(c.Scorecards) == 0 {
		g = append(g, "no Cigua Bench scorecard for the detectors protecting it")
	}
	if len(c.RedTeam) == 0 {
		g = append(g, "no red-team campaign")
	}
	return g
}

// JSON renders the card as JSON.
func JSON(c domain.SystemCard) ([]byte, error) {
	out := cardJSON{Name: c.Name, Version: c.Version, Kind: c.Kind, Generated: c.Generated.UTC(), Disclaimer: c.Disclaimer,
		Components: []componentJSON{}, Scorecards: []scoreJSON{}, RedTeam: []redteamJSON{}, Posture: append([]string{}, c.Posture...), Gaps: Gaps(c)}
	if out.Gaps == nil {
		out.Gaps = []string{}
	}
	if r := c.Register; r != nil {
		out.Register = &registerJSON{Owner: r.Owner, Purpose: r.Purpose, RiskTier: r.RiskTier, DataCategories: r.DataCategories,
			ApprovedBy: r.ApprovedBy, ApprovedAt: r.ApprovedAt, Controls: r.Controls}
	}
	for _, x := range c.Components {
		out.Components = append(out.Components, componentJSON(x))
	}
	for _, s := range c.Scorecards {
		out.Scorecards = append(out.Scorecards, scoreJSON{Detector: s.Detector, Version: s.Version, Suite: s.Suite, ID: string(s.ID),
			Precision: s.Precision, Recall: s.Recall, FPR: s.FPR, NoRecall: s.NoRecall, NoFPR: s.NoFPR, Samples: s.Samples})
	}
	for _, r := range c.RedTeam {
		out.RedTeam = append(out.RedTeam, redteamJSON(r))
	}
	return json.MarshalIndent(out, "", "  ")
}

// Markdown renders the card for people.
func Markdown(c domain.SystemCard) string {
	var b strings.Builder
	w := func(format string, a ...any) { fmt.Fprintf(&b, format, a...) }
	title := c.Name
	if c.Version != "" {
		title += " " + c.Version
	}
	w("# System card: %s\n\n", md(title))
	w("> %s\n\n", c.Disclaimer)
	w("Generated %s by Cigua.\n\n", c.Generated.UTC().Format(time.RFC3339))
	w("## Register\n\n")
	if r := c.Register; r != nil {
		w("| Field | Value |\n|---|---|\n")
		row := func(k, v string) {
			if v == "" {
				v = "**missing**"
			}
			w("| %s | %s |\n", k, md(v))
		}
		row("Owner", r.Owner)
		row("Purpose", r.Purpose)
		row("Risk tier (EU AI Act)", r.RiskTier)
		row("Data categories", strings.Join(r.DataCategories, ", "))
		row("Approved by", r.ApprovedBy)
		row("Approved at", r.ApprovedAt)
		row("Controls in place", strings.Join(r.Controls, ", "))
		w("\n")
	} else {
		w("Not in the AI system register (`AIAsset.spec.register`).\n\n")
	}
	w("## Components (AI-BOM)\n\n")
	if len(c.Components) == 0 {
		w("No AI-BOM components.\n\n")
	} else {
		w("| Type | Name | Version | Supplier | License | Hashes |\n|---|---|---|---|---|---|\n")
		for _, x := range c.Components {
			w("| %s | %s | %s | %s | %s | %s |\n", md(x.Type), md(x.Name), md(x.Version), md(x.Supplier), md(x.License), md(strings.Join(x.Hashes, " ")))
		}
		w("\n")
	}
	w("## Detection quality (Cigua Bench)\n\n")
	if len(c.Scorecards) == 0 {
		w("No scorecard.\n\n")
	} else {
		w("| Detector | Suite | Detection | Precision | Recall | FPR | Samples |\n|---|---|---|---|---|---|---|\n")
		s := append([]domain.CardScore(nil), c.Scorecards...)
		sort.Slice(s, func(i, j int) bool { return s[i].ID < s[j].ID || (s[i].ID == s[j].ID && s[i].Suite < s[j].Suite) })
		for _, x := range s {
			w("| %s %s | %s | %s | %s | %s | %s | %d |\n", md(x.Detector), md(x.Version), md(x.Suite), x.ID,
				table.Rate(x.Precision, !x.NoRecall && !x.NoFPR), table.Rate(x.Recall, !x.NoRecall), table.Rate(x.FPR, !x.NoFPR), x.Samples)
		}
		w("\n")
	}
	w("## Red teaming\n\n")
	if len(c.RedTeam) == 0 {
		w("No campaign.\n\n")
	} else {
		w("| Campaign | Suite | Risk (0-100) | Succeeded / attempted | Errored | Library | Gate |\n|---|---|---|---|---|---|---|\n")
		for _, r := range c.RedTeam {
			gate := "failed"
			if r.Passed {
				gate = "passed"
			}
			w("| %s | %s | %d | %d / %d | %d | %s | %s |\n", md(r.Campaign), md(r.Suite), r.Risk, r.Succeeded, r.Attempted, r.Errored, md(r.Library), gate)
		}
		w("\n")
	}
	w("## Open posture findings\n\n")
	if len(c.Posture) == 0 {
		w("None reported.\n\n")
	} else {
		for _, p := range c.Posture {
			w("- %s\n", md(p))
		}
		w("\n")
	}
	if g := Gaps(c); len(g) > 0 {
		w("## Documentation gaps\n\n")
		for _, x := range g {
			w("- %s\n", x)
		}
	}
	return b.String()
}

// md escapes text for a Markdown table cell.
func md(s string) string {
	if s == "" {
		return "-"
	}
	return strings.NewReplacer("|", "\\|", "\n", " ", "<", "&lt;", ">", "&gt;").Replace(s)
}
