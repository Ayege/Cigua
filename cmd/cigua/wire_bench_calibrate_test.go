package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ayege/cigua/adapters/inbound/cli"
	"github.com/ayege/cigua/adapters/outbound/store"
	"github.com/ayege/cigua/api/v1alpha1"
	"github.com/ayege/cigua/catalog"
	"github.com/ayege/cigua/core/domain"
)

// sweepPoint is one threshold of a sweep with its counts.
func sweepPoint(t float64, tp, fn, fp, tn int) domain.ThresholdPoint {
	p := domain.ThresholdPoint{Threshold: t, DetectionScore: domain.DetectionScore{TP: tp, FN: fn, FP: fp, TN: tn}}
	p.Derive()
	return p
}

// TestBenchCalibrate (B279): bench calibrate turns the sweeps of a scorecard
// (bench run --sweep) into a threshold change of a SecurityProfile to
// review: a table, the rule lines before and after, and with -o the
// calibrated profile, which loads. A quorum rule is left alone.
func TestBenchCalibrate(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	profile := write("profile.yaml", `apiVersion: cigua.dev/v1beta1
kind: SecurityProfile
metadata: {name: default}
spec:
  defaultAction: block
  detections:
    - {id: CG-DLP-001, action: redact, threshold: "0.7"}
    - {id: CG-TOX-001, action: flag, threshold: "0.8", minDetectors: 2}
`)
	points := []domain.ThresholdPoint{sweepPoint(0.5, 38, 2, 6, 194), sweepPoint(0.6, 36, 4, 2, 198), sweepPoint(0.7, 30, 10, 1, 199), sweepPoint(0.8, 20, 20, 0, 200)}
	card := domain.Scorecard{Detector: "ml-detectors", Suite: "dev", SuiteVer: "1", Normalized: true,
		Sweeps: []domain.Sweep{{ID: "CG-DLP-001", MaxFPR: 0.01, Points: points}, {ID: "CG-TOX-001", MaxFPR: 0.01, Points: points}}}
	b, err := store.MarshalScorecard(card)
	if err != nil {
		t.Fatal(err)
	}
	cardPath := write("card.yaml", string(b))
	outPath := filepath.Join(dir, "calibrated.yaml")
	var out bytes.Buffer
	env := &cli.Env{Out: &out, Err: &out, Version: "test", Catalog: catalog.Default(), Getenv: func(string) string { return "" }}
	if code := newApp().Run(context.Background(), env, []string{"bench", "calibrate", "--profile", profile, "--scorecard", cardPath, "-o", outPath}); code != 0 {
		t.Fatalf("exit %d: %s", code, out.String())
	}
	for _, want := range []string{
		"CG-DLP-001  0.70 -> 0.60  0.750 -> 0.900  0.005 -> 0.010  40         200",
		`-  - {id: CG-DLP-001, action: redact, threshold: "0.7"}`,
		`+  - {id: CG-DLP-001, action: redact, threshold: "0.6"}`,
		"minDetectors 2",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, out.String())
		}
	}
	sp, err := v1alpha1.LoadProfile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	p, err := sp.ToDomain()
	if err != nil {
		t.Fatal(err)
	}
	if r := p.Rule("CG-DLP-001"); r.Threshold != 0.6 || r.Action != domain.ActionRedact {
		t.Errorf("CG-DLP-001 = %+v, want threshold 0.6, action redact", r)
	}
	if r := p.Rule("CG-TOX-001"); r.Threshold != 0.8 || r.MinDetectors != 2 {
		t.Errorf("the quorum rule changed: %+v", r)
	}
}
