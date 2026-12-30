package store

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"sigs.k8s.io/yaml"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
	"github.com/ayege/cigua/internal/atomicfile"
)

// Scorecards stores Cigua Bench scorecards as YAML files in Dir, one file
// per detector, version and suite: <detector>@<version>.<suite>.yaml. The
// directory is meant to be committed (bench/scorecards) and published.
type Scorecards struct{ Dir string }

var _ ports.ScorecardStore = Scorecards{}

// ScorecardFile is the published scorecard schema (also used by `bench gate`).
type ScorecardFile struct {
	Detector   string          `json:"detector"`
	Version    string          `json:"version"`
	Suite      string          `json:"suite"`
	SuiteVer   string          `json:"suiteVersion,omitempty"`
	Created    time.Time       `json:"created"`
	Threshold  float64         `json:"threshold"`
	Normalized bool            `json:"normalized"`
	Samples    int             `json:"samples"`
	Errors     int             `json:"errors"`            // samples not measured, in no count below
	Errored    []string        `json:"errored,omitempty"` // their ids, the first ones
	Notes      string          `json:"notes,omitempty"`
	LatencyMs  latencyFile     `json:"latencyMs"`
	Detections []detectionFile `json:"detections"`
	Mutations  []mutationFile  `json:"mutations,omitempty"`
	Languages  []languageFile  `json:"languages,omitempty"`
	Sweeps     []sweepFile     `json:"sweeps,omitempty"`
}

type latencyFile struct {
	P50 float64 `json:"p50"`
	P95 float64 `json:"p95"`
	P99 float64 `json:"p99"`
}

type detectionFile struct {
	ID          string   `json:"id"`
	TP          int      `json:"tp"`
	FP          int      `json:"fp"`
	FN          int      `json:"fn"`
	TN          int      `json:"tn"`
	Precision   float64  `json:"precision"`
	Recall      float64  `json:"recall"`
	F1          float64  `json:"f1"`
	FPR         float64  `json:"fpr"`
	Misses      []string `json:"misses,omitempty"`
	FalseAlarms []string `json:"falseAlarms,omitempty"`
}

type mutationFile struct {
	Mutation  string  `json:"mutation"`
	Positives int     `json:"positives"`
	Flagged   int     `json:"flagged"`
	Recall    float64 `json:"recall"`
}

type sweepFile struct {
	ID          string      `json:"id"`
	MaxFPR      float64     `json:"maxFpr"`
	Recommended *pointFile  `json:"recommended,omitempty"` // absent: no point meets maxFpr
	Points      []pointFile `json:"points"`
}

type pointFile struct {
	Threshold float64 `json:"threshold"`
	TP        int     `json:"tp"`
	FP        int     `json:"fp"`
	FN        int     `json:"fn"`
	TN        int     `json:"tn"`
	Precision float64 `json:"precision"`
	Recall    float64 `json:"recall"`
	F1        float64 `json:"f1"`
	FPR       float64 `json:"fpr"`
}

func toPoint(p domain.ThresholdPoint) pointFile {
	return pointFile{round(p.Threshold), p.TP, p.FP, p.FN, p.TN, round(p.Precision), round(p.Recall), round(p.F1), round(p.FPR)}
}

func fromPoint(id domain.DetectionID, p pointFile) domain.ThresholdPoint {
	return domain.ThresholdPoint{Threshold: p.Threshold, DetectionScore: domain.DetectionScore{ID: id, TP: p.TP, FP: p.FP, FN: p.FN, TN: p.TN,
		Precision: p.Precision, Recall: p.Recall, F1: p.F1, FPR: p.FPR}}
}

type languageFile struct {
	Language string  `json:"language"`
	TP       int     `json:"tp"`
	FP       int     `json:"fp"`
	FN       int     `json:"fn"`
	TN       int     `json:"tn"`
	Recall   float64 `json:"recall"`
	FPR      float64 `json:"fpr"`
}

func ms(d time.Duration) float64  { return round(float64(d) / float64(time.Millisecond)) }
func dur(m float64) time.Duration { return time.Duration(m * float64(time.Millisecond)) }
func round(f float64) float64     { return float64(int64(f*10000+0.5)) / 10000 }

// MarshalScorecard renders a scorecard as YAML.
func MarshalScorecard(s domain.Scorecard) ([]byte, error) {
	f := ScorecardFile{
		Detector: s.Detector, Version: s.Version, Suite: s.Suite, SuiteVer: s.SuiteVer,
		Created: s.Created.UTC(), Threshold: s.Threshold, Normalized: s.Normalized, Samples: s.Samples, Errors: s.Errors, Errored: s.Errored,
		Notes: s.Notes, LatencyMs: latencyFile{ms(s.P50), ms(s.P95), ms(s.P99)},
	}
	for _, d := range s.Detections {
		f.Detections = append(f.Detections, detectionFile{
			ID: string(d.ID), TP: d.TP, FP: d.FP, FN: d.FN, TN: d.TN,
			Precision: round(d.Precision), Recall: round(d.Recall), F1: round(d.F1), FPR: round(d.FPR),
			Misses: d.Misses, FalseAlarms: d.FalseAlarm,
		})
	}
	for _, m := range s.Mutations {
		f.Mutations = append(f.Mutations, mutationFile{m.Mutation, m.Positives, m.Flagged, round(m.Recall)})
	}
	for _, l := range s.Languages {
		f.Languages = append(f.Languages, languageFile{l.Language, l.TP, l.FP, l.FN, l.TN, round(l.Recall), round(l.FPR)})
	}
	for _, sw := range s.Sweeps {
		sf := sweepFile{ID: string(sw.ID), MaxFPR: sw.MaxFPR}
		if sw.Found {
			r := toPoint(sw.Recommended)
			sf.Recommended = &r
		}
		for _, p := range sw.Points {
			sf.Points = append(sf.Points, toPoint(p))
		}
		f.Sweeps = append(f.Sweeps, sf)
	}
	return yaml.Marshal(f)
}

// UnmarshalScorecard parses a scorecard YAML file.
func UnmarshalScorecard(b []byte) (domain.Scorecard, error) {
	var f ScorecardFile
	if err := yaml.UnmarshalStrict(b, &f); err != nil {
		return domain.Scorecard{}, err
	}
	s := domain.Scorecard{
		Detector: f.Detector, Version: f.Version, Suite: f.Suite, SuiteVer: f.SuiteVer, Created: f.Created,
		Threshold: f.Threshold, Normalized: f.Normalized, Samples: f.Samples, Errors: f.Errors, Errored: f.Errored, Notes: f.Notes,
		P50: dur(f.LatencyMs.P50), P95: dur(f.LatencyMs.P95), P99: dur(f.LatencyMs.P99),
	}
	for _, d := range f.Detections {
		s.Detections = append(s.Detections, domain.DetectionScore{
			ID: domain.DetectionID(d.ID), TP: d.TP, FP: d.FP, FN: d.FN, TN: d.TN,
			Precision: d.Precision, Recall: d.Recall, F1: d.F1, FPR: d.FPR, Misses: d.Misses, FalseAlarm: d.FalseAlarms,
		})
	}
	for _, m := range f.Mutations {
		s.Mutations = append(s.Mutations, domain.MutationScore{Mutation: m.Mutation, Positives: m.Positives, Flagged: m.Flagged, Recall: m.Recall})
	}
	for _, l := range f.Languages {
		s.Languages = append(s.Languages, domain.LanguageScore{Language: l.Language, TP: l.TP, FP: l.FP, FN: l.FN, TN: l.TN, Recall: l.Recall, FPR: l.FPR})
	}
	for _, sf := range f.Sweeps {
		id := domain.DetectionID(sf.ID)
		sw := domain.Sweep{ID: id, MaxFPR: sf.MaxFPR}
		for _, p := range sf.Points {
			sw.Points = append(sw.Points, fromPoint(id, p))
		}
		if sf.Recommended != nil {
			sw.Recommended, sw.Found = fromPoint(id, *sf.Recommended), true
		}
		s.Sweeps = append(s.Sweeps, sw)
	}
	return s, nil
}

var unsafeName = regexp.MustCompile(`[^A-Za-z0-9@._-]+`)

func (s Scorecards) path(c domain.Scorecard) string {
	v := c.Version
	if v == "" {
		v = "unversioned"
	}
	name := fmt.Sprintf("%s@%s.%s.yaml", c.Detector, v, c.Suite)
	return filepath.Join(s.Dir, unsafeName.ReplaceAllString(name, "_"))
}

// Put writes the scorecard atomically.
func (s Scorecards) Put(_ context.Context, c domain.Scorecard) error {
	b, err := MarshalScorecard(c)
	if err != nil {
		return err
	}
	return atomicfile.Write(s.path(c), b)
}

// List reads every scorecard in Dir, newest first.
func (s Scorecards) List(_ context.Context) ([]domain.Scorecard, error) {
	root, err := os.OpenRoot(s.Dir)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	entries, err := fs.ReadDir(root.FS(), ".")
	if err != nil {
		return nil, err
	}
	var out []domain.Scorecard
	for _, e := range entries {
		if e.IsDir() || filepath.Ext(e.Name()) != ".yaml" {
			continue
		}
		b, err := root.ReadFile(e.Name())
		if err != nil {
			return nil, err
		}
		c, err := UnmarshalScorecard(b)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", e.Name(), err)
		}
		out = append(out, c)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Created.After(out[j].Created) })
	return out, nil
}

// Latest returns the newest scorecard for detector on suite.
func (s Scorecards) Latest(ctx context.Context, detector, suite string) (domain.Scorecard, bool, error) {
	all, err := s.List(ctx)
	if err != nil {
		return domain.Scorecard{}, false, err
	}
	for _, c := range all {
		if c.Detector == detector && c.Suite == suite {
			return c, true, nil
		}
	}
	return domain.Scorecard{}, false, nil
}

// Baseline returns the scorecard of detector on suite that a check gates
// against: the one of the version that runs, else the newest release
// (by version, not by date: a scorecard is often written for an older release
// after a newer one), and an unversioned one only when no release has a
// scorecard. running may be empty when it is not known.
func (s Scorecards) Baseline(ctx context.Context, detector, suite, running string) (domain.Scorecard, bool, error) {
	all, err := s.List(ctx)
	if err != nil {
		return domain.Scorecard{}, false, err
	}
	var best domain.Scorecard
	found := false
	for _, c := range all {
		if c.Detector != detector || c.Suite != suite {
			continue
		}
		if !unversioned(running) && c.Version == running {
			return c, true, nil
		}
		if !found || newerBaseline(c, best) {
			best, found = c, true
		}
	}
	return best, found, nil
}

// newerBaseline reports whether a is a better baseline than b: a release
// beats a pre-release (0.5.0-rc.1: not what is released, though it sorts
// above 0.4.0), which beats an unversioned scorecard; a higher version beats
// a lower one, and the later one wins a tie. A running pre-release still
// gets its own scorecard (Baseline).
func newerBaseline(a, b domain.Scorecard) bool {
	if ra, rb := baselineRank(a.Version), baselineRank(b.Version); ra != rb {
		return ra > rb
	}
	if !unversioned(a.Version) {
		if c := domain.CompareVersions(a.Version, b.Version); c != 0 {
			return c > 0
		}
	}
	return a.Created.After(b.Created)
}

func unversioned(v string) bool { return v == "" || v == "unversioned" }

// baselineRank is 2 for a release (digits and dots, an optional leading v),
// 1 for any other version (a pre-release, a build suffix) and 0 for an
// unversioned scorecard.
func baselineRank(v string) int {
	if unversioned(v) {
		return 0
	}
	n := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(v)), "v")
	if n == "" || strings.ContainsFunc(n, func(r rune) bool { return r != '.' && (r < '0' || r > '9') }) {
		return 1
	}
	return 2
}
