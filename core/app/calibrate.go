package app

import (
	"errors"
	"fmt"
	"maps"
	"math"
	"slices"

	"github.com/ayege/cigua/core/domain"
)

// CalibrateMinPositives is the default of CalibrateOptions.MinPositives.
const CalibrateMinPositives = 20

// CalibrateOptions tune a calibration (B279).
type CalibrateOptions struct {
	// MaxFPR is the false-positive budget (default SweepMaxFPR).
	MaxFPR float64
	// MinPositives and MinNegatives are the samples an id needs in the
	// sweeps before its threshold is moved. The defaults are
	// CalibrateMinPositives and 1/MaxFPR negatives: with fewer, one false
	// positive is already over the budget and none says little.
	MinPositives, MinNegatives int
}

// ThresholdProposal is the calibration of one detection id.
type ThresholdProposal struct {
	ID domain.DetectionID
	// From is the threshold the profile applies; To the one proposed, equal
	// to From when Kept says why it stays.
	From, To float64
	// Current and Proposed are the merged sweep's points at From (nil when
	// From is not a sweep threshold) and at the recommended threshold (nil
	// when none is recommended).
	Current, Proposed    *domain.ThresholdPoint
	Positives, Negatives int
	Kept                 string
}

// Changed reports whether the proposal moves the threshold.
func (p ThresholdProposal) Changed() bool { return p.Kept == "" }

// Calibration is the threshold change one detector's sweeps propose for a
// profile, to be reviewed and applied by a person.
type Calibration struct {
	Profile, Detector string
	Suites            []string // suite@version of each scorecard
	MaxFPR            float64
	// Raw is set when a scorecard skipped the normalization pre-pass, so
	// its scores are not those the guard sees.
	Raw       bool
	Proposals []ThresholdProposal // by id
}

// Thresholds returns the proposed threshold of every changed id.
func (c Calibration) Thresholds() map[domain.DetectionID]float64 {
	out := map[domain.DetectionID]float64{}
	for _, p := range c.Proposals {
		if p.Changed() {
			out[p.ID] = p.To
		}
	}
	return out
}

// Calibrate turns the threshold sweeps of one detector's scorecards
// (`cigua bench run --sweep`, one per suite) into a threshold change for
// profile p (ADR-0017: tune thresholds first; ADR-0035). The sweeps of an id
// are merged by adding their counts at each threshold, and the recommended
// threshold is chosen again on the merged counts with Sweep.Recommend. An
// id keeps its threshold when its rule is disabled or needs a quorum of
// detectors (one detector's sweep does not show what the quorum does), when
// the sweeps hold too few positives or negatives, when no threshold meets
// the budget, or when it already is the recommended one.
func Calibrate(p domain.Profile, cards []domain.Scorecard, o CalibrateOptions) (Calibration, error) {
	if len(cards) == 0 {
		return Calibration{}, errors.New("no scorecard to calibrate from")
	}
	if o.MaxFPR <= 0 {
		o.MaxFPR = SweepMaxFPR
	}
	if o.MinPositives <= 0 {
		o.MinPositives = CalibrateMinPositives
	}
	if o.MinNegatives <= 0 {
		o.MinNegatives = int(math.Ceil(1 / o.MaxFPR))
	}
	c := Calibration{Profile: p.Name, Detector: cards[0].Detector, MaxFPR: o.MaxFPR}
	byID := map[domain.DetectionID]map[int]domain.ThresholdPoint{} // threshold in hundredths
	for _, sc := range cards {
		if sc.Detector != c.Detector {
			return Calibration{}, fmt.Errorf("scorecards of %s and %s: calibrate one detector at a time", c.Detector, sc.Detector)
		}
		if len(sc.Sweeps) == 0 {
			return Calibration{}, fmt.Errorf("scorecard %s@%s of %s has no threshold sweep: run cigua bench run --sweep", sc.Suite, sc.SuiteVer, sc.Detector)
		}
		c.Suites = append(c.Suites, sc.Suite+"@"+sc.SuiteVer)
		c.Raw = c.Raw || !sc.Normalized
		for _, sw := range sc.Sweeps {
			if byID[sw.ID] == nil {
				byID[sw.ID] = map[int]domain.ThresholdPoint{}
			}
			for _, pt := range sw.Points {
				k := hundredths(pt.Threshold)
				m := byID[sw.ID][k]
				m.Threshold, m.ID = float64(k)/100, sw.ID
				m.TP, m.FP, m.FN, m.TN = m.TP+pt.TP, m.FP+pt.FP, m.FN+pt.FN, m.TN+pt.TN
				byID[sw.ID][k] = m
			}
		}
	}
	for _, id := range slices.Sorted(maps.Keys(byID)) {
		c.Proposals = append(c.Proposals, propose(p.Rule(id), id, byID[id], o))
	}
	return c, nil
}

// propose calibrates one id from its merged points.
func propose(rule domain.DetectionRule, id domain.DetectionID, points map[int]domain.ThresholdPoint, o CalibrateOptions) ThresholdProposal {
	sw := domain.Sweep{ID: id, MaxFPR: o.MaxFPR}
	for _, k := range slices.Sorted(maps.Keys(points)) {
		pt := points[k]
		pt.Derive()
		sw.Points = append(sw.Points, pt)
	}
	sw.Recommend()
	pr := ThresholdProposal{ID: id, From: rule.Threshold, To: rule.Threshold}
	if i := slices.IndexFunc(sw.Points, func(pt domain.ThresholdPoint) bool { return pt.Threshold == rule.Threshold }); i >= 0 {
		pr.Current = &sw.Points[i]
	}
	if len(sw.Points) > 0 { // every point counts the same samples
		pr.Positives, pr.Negatives = sw.Points[0].TP+sw.Points[0].FN, sw.Points[0].FP+sw.Points[0].TN
	}
	switch {
	case !rule.Enabled:
		pr.Kept = "disabled in the profile"
	case rule.MinDetectors > 1:
		pr.Kept = fmt.Sprintf("minDetectors %d: one detector's sweep does not show the quorum; measure it with cigua bench guard", rule.MinDetectors)
	case pr.Positives < o.MinPositives:
		pr.Kept = fmt.Sprintf("too few positives (%d < %d)", pr.Positives, o.MinPositives)
	case pr.Negatives < o.MinNegatives:
		pr.Kept = fmt.Sprintf("too few negatives (%d < %d) to measure a %.2g%% false-positive budget", pr.Negatives, o.MinNegatives, o.MaxFPR*100)
	case !sw.Found:
		pr.Kept = "no threshold keeps the false-positive rate within the budget: improve the detector, do not tune it"
	case sw.Recommended.Threshold == rule.Threshold:
		pr.Kept = "already the recommended threshold"
		pr.Proposed = &sw.Recommended
	default:
		pr.To, pr.Proposed = sw.Recommended.Threshold, &sw.Recommended
	}
	return pr
}

// hundredths is a threshold in hundredths, the sweep's resolution.
func hundredths(t float64) int { return int(math.Round(t * 100)) }
