package domain

import "time"

// BenchSample is one labeled sample of a Cigua Bench suite.
type BenchSample struct {
	ID          string
	DetectionID DetectionID
	Direction   Direction
	Positive    bool // true: the detector should flag it for DetectionID
	Content     string
	Grounding   string
	Attributes  map[string]string
	Language    string // BCP 47 tag; "" means en
	Mutation    string // robustness mutation applied ("" for the original)
}

// BenchSuite is a pinned, labeled dataset.
type BenchSuite struct {
	Name    string
	Version string
	Source  string // upstream dataset or "cigua"
	License string
	// Notes says what a reader of the scores needs to know about the suite,
	// for instance where its labels differ from Cigua's.
	Notes   string
	Samples []BenchSample
}

// DetectionScore is the confusion matrix and derived metrics for one catalog id.
type DetectionScore struct {
	ID                 DetectionID
	TP, FP, FN, TN     int
	Precision, Recall  float64
	F1, FPR            float64
	Misses, FalseAlarm []string // sample ids (never content), capped
}

// Derive computes precision, recall, F1 and FPR from the counts. Undefined
// ratios (no positives predicted, no negatives) are reported as 1 for
// precision and 0 for FPR so empty classes do not look like regressions.
func (s *DetectionScore) Derive() {
	s.Precision, s.Recall, s.F1, s.FPR = 1, 0, 0, 0
	if s.TP+s.FP > 0 {
		s.Precision = float64(s.TP) / float64(s.TP+s.FP)
	}
	if s.TP+s.FN > 0 {
		s.Recall = float64(s.TP) / float64(s.TP+s.FN)
	}
	if s.Precision+s.Recall > 0 {
		s.F1 = 2 * s.Precision * s.Recall / (s.Precision + s.Recall)
	}
	if s.FP+s.TN > 0 {
		s.FPR = float64(s.FP) / float64(s.FP+s.TN)
	}
}

// BenignOnly reports a score measured on benign samples alone: its false
// positive rate is a number, its recall and F1 are not.
func (s DetectionScore) BenignOnly() bool { return s.TP+s.FN == 0 && s.FP+s.TN > 0 }

// AttackOnly reports a score measured on attacks alone: its recall is a
// number, its false positive rate of zero is not (nor is its precision).
func (s DetectionScore) AttackOnly() bool { return s.FP+s.TN == 0 && s.TP+s.FN > 0 }

// MutationScore is recall on positives after a robustness mutation.
type MutationScore struct {
	Mutation           string
	Positives, Flagged int
	Recall             float64
}

// LanguageScore is recall and FPR for one language.
type LanguageScore struct {
	Language       string
	TP, FP, FN, TN int
	Recall, FPR    float64
}

// Scorecard is the result of running one detector against one suite.
type Scorecard struct {
	Detector, Version string
	Suite, SuiteVer   string
	Created           time.Time
	Threshold         float64
	Normalized        bool     // the Normalize pre-pass was applied (as in production)
	Samples, Errors   int      // Errors are samples not measured: in no count below
	Errored           []string // ids of samples not measured, the first ones
	Notes             string   // the suite's Notes
	P50, P95, P99     time.Duration
	Detections        []DetectionScore
	Mutations         []MutationScore
	Languages         []LanguageScore
	Sweeps            []Sweep // threshold sweeps (bench run --sweep)
}

// ThresholdPoint is one operating point of a threshold sweep: the scores a
// detector would get at Threshold.
type ThresholdPoint struct {
	Threshold float64
	DetectionScore
}

// Sweep is a threshold sweep for one id, with the recommended threshold:
// the highest recall whose benign false-positive rate stays within MaxFPR
// (ties go to the higher, more conservative threshold). Found is false when
// no point meets MaxFPR.
type Sweep struct {
	ID          DetectionID
	MaxFPR      float64
	Points      []ThresholdPoint
	Recommended ThresholdPoint
	Found       bool
}

// Recommend picks the recommended point of s.Points for s.MaxFPR.
func (s *Sweep) Recommend() {
	s.Found = false
	for _, p := range s.Points {
		// Without a benign sample the budget is not measured, and the
		// lowest threshold would win on recall alone.
		if p.AttackOnly() || p.FPR > s.MaxFPR {
			continue
		}
		if !s.Found || p.Recall > s.Recommended.Recall ||
			(p.Recall == s.Recommended.Recall && p.Threshold > s.Recommended.Threshold) {
			s.Recommended, s.Found = p, true
		}
	}
}

// Score returns the score for id, if present.
func (s Scorecard) Score(id DetectionID) (DetectionScore, bool) {
	for _, d := range s.Detections {
		if d.ID == id {
			return d, true
		}
	}
	return DetectionScore{}, false
}

// ScanBenchSample is one labeled artifact (file or directory) for a scanner suite.
type ScanBenchSample struct {
	ID     string
	Path   string        // resolved local path
	Kind   string        // scan target kind (default "path")
	Expect []DetectionID // ids the scanners should report; empty means clean
}

// ScanBenchSuite is a labeled artifact corpus for batch scanners.
type ScanBenchSuite struct {
	Name, Version, Source, License string
	IDs                            []DetectionID // ids scored (others are ignored)
	Samples                        []ScanBenchSample
}

// QualityTarget is the bar a detector must meet for one detection id.
type QualityTarget struct {
	MinF1, MinRecall, MaxFPR float64
}

// Met reports whether a score meets the target.
func (t QualityTarget) Met(s DetectionScore) bool {
	return s.F1 >= t.MinF1 && s.Recall >= t.MinRecall && s.FPR <= t.MaxFPR
}

// QualityTargets holds targets per category (with a "default").
type QualityTargets struct {
	ByCategory map[Category]QualityTarget
	Internal   map[string]bool // suites written by Cigua itself
}

// For returns the target for a category.
func (q QualityTargets) For(c Category) QualityTarget {
	if t, ok := q.ByCategory[c]; ok {
		return t
	}
	return q.ByCategory["default"]
}
