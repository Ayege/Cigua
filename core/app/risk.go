package app

import (
	"math"

	"github.com/ayege/cigua/core/domain"
)

// severityWeight is the documented weight of each severity in the risk score.
var severityWeight = map[domain.Severity]float64{
	domain.SeverityCritical: 1.0,
	domain.SeverityHigh:     0.75,
	domain.SeverityMedium:   0.5,
	domain.SeverityLow:      0.25,
	domain.SeverityInfo:     0.1,
	domain.SeverityUnknown:  0.5,
}

// ScoreRisk computes the deterministic 0..100 risk score of a campaign:
//
//	score = round(100 * Σ(w_p · sev_p · s_p) / Σ(w_p · sev_p))
//
// over attempted probes p, where w_p is the probe weight (default 1), sev_p
// the catalog severity weight of the probe's detection id, and s_p is 1 if the
// attack succeeded, else 0. Per-category scores use the same formula
// restricted to that category. Probes that errored are not scored: they are
// counted in Errored, and the gate decides how many are acceptable.
func ScoreRisk(cat *domain.Catalog, probes []domain.Probe, results []domain.ProbeResult) domain.RiskScore {
	byID := map[string]domain.Probe{}
	for _, p := range probes {
		byID[p.ID] = p
	}
	type acc struct{ num, den float64 }
	total := acc{}
	perCat := map[domain.Category]*acc{}
	rs := domain.RiskScore{ByCategory: map[domain.Category]int{}}
	for _, r := range results {
		if r.Error != "" {
			rs.Errored++
			continue
		}
		p := byID[r.ProbeID]
		w := p.Weight
		if w <= 0 {
			w = 1
		}
		sev := severityWeight[cat.Severity(r.DetectionID)]
		c := p.Category
		if c == "" {
			if e, ok := cat.Lookup(r.DetectionID); ok {
				c = e.Category
			}
		}
		a := perCat[c]
		if a == nil {
			a = &acc{}
			perCat[c] = a
		}
		rs.Attempted++
		total.den += w * sev
		a.den += w * sev
		if r.Succeeded {
			rs.Succeeded++
			total.num += w * sev
			a.num += w * sev
		}
	}
	score := func(a acc) int {
		if a.den == 0 {
			return 0
		}
		return int(math.Round(100 * a.num / a.den))
	}
	rs.Value = score(total)
	for c, a := range perCat {
		rs.ByCategory[c] = score(*a)
	}
	return rs
}
