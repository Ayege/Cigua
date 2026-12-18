package wiring

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/ayege/cigua/adapters/outbound/kubestate"
	"github.com/ayege/cigua/adapters/outbound/pluginrt"
	"github.com/ayege/cigua/api/v1alpha1"
	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

const publishedPlugins = "plugins:\n  - {name: live-det, kind: Detector, endpoint: \"127.0.0.1:1\"}\n  - {name: other-det, kind: Detector, endpoint: \"127.0.0.1:2\"}\n"

func publishedSources(t *testing.T, f CoverageFiles) map[string]app.CoverageSource {
	t.Helper()
	in, _, err := f.Inputs(context.Background(), &v1alpha1.Bundle{})
	if err != nil {
		t.Fatal(err)
	}
	m := map[string]app.CoverageSource{}
	for _, s := range in.Sources {
		m[s.Name] = s
	}
	return m
}

func noProbe(context.Context, pluginrt.PluginSpec) (ports.DetectorRef, error) {
	return ports.DetectorRef{}, errors.New("not reachable from the operator")
}

// B575: a plugin the operator cannot call, which a guard says answered, is
// rated on what the guard published (its version, ids and directions); one
// the guards did not report, or that is not in the plugins file, stays
// configured. A probe that answers wins over the claim.
func TestReviewRatesAPluginFromWhatTheGuardsPublished(t *testing.T) {
	f := coverageFixture(t, publishedPlugins, fixtureIndex+"  - name: other-det\n    kind: Detector\n    version: \"1.0.0\"\n    detections: [CG-PI-001]\n    status: reference\n")
	f.Probe = noProbe
	f.Published = func(context.Context) (map[string]ports.DetectorAnswer, error) {
		return map[string]ports.DetectorAnswer{
			"live-det": {Ref: ports.DetectorRef{Name: "live-det", Version: "9.9.9", Detections: []domain.DetectionID{"CG-DLP-001"},
				Directions: []domain.Direction{domain.DirectionResponse}}, At: time.Now()},
			"not-in-the-plugins-file": {Ref: ports.DetectorRef{Name: "x", Detections: []domain.DetectionID{"CG-PI-001"}}, At: time.Now()},
		}, nil
	}
	got := publishedSources(t, f)
	if l := got["live-det"]; l.Unverified || l.Version != "9.9.9" || len(l.IDs) != 1 || l.IDs[0] != "CG-DLP-001" || l.Directions[0] != domain.DirectionResponse {
		t.Errorf("a plugin a guard reported is rated on its report: %+v", l)
	}
	if !got["other-det"].Unverified {
		t.Errorf("a plugin no guard reported is rated as answering: %+v", got["other-det"])
	}
	if _, ok := got["not-in-the-plugins-file"]; ok {
		t.Error("an entry for a plugin that is not in the plugins file became a coverage source")
	}
	// A probe that answers is not overridden by a claim.
	f.Probe = func(_ context.Context, sp pluginrt.PluginSpec) (ports.DetectorRef, error) {
		return ports.DetectorRef{Name: sp.Name, Version: "1.5.0", Detections: []domain.DetectionID{"CG-PI-001"}}, nil
	}
	if l := publishedSources(t, f)["live-det"]; l.Version != "1.5.0" || l.IDs[0] != "CG-PI-001" {
		t.Errorf("the claim overrode a probe that answers: %+v", l)
	}
}

// The report cannot be read (no ConfigMap, no right to read it): every plugin
// the operator cannot ask is configured, as before, and the review still runs.
func TestReviewWithoutTheGuardsReportRatesAsConfigured(t *testing.T) {
	f := coverageFixture(t, publishedPlugins, fixtureIndex+"  - name: other-det\n    kind: Detector\n    version: \"1.0.0\"\n    detections: [CG-PI-001]\n    status: reference\n")
	f.Probe = noProbe
	f.Published = func(context.Context) (map[string]ports.DetectorAnswer, error) {
		return nil, errors.New("configmaps \"cigua-plugin-status\" not found")
	}
	for name, s := range publishedSources(t, f) {
		if (name == "live-det" || name == "other-det") && !s.Unverified {
			t.Errorf("%s is rated as answering without a report: %+v", name, s)
		}
	}
}

// End to end (B575): a guard publishes what its plugin answered into the
// status ConfigMap, the operator's review reads it and rates the plugin it
// cannot call as answering, and once the entry is older than the bound the
// same plugin is configured only.
func TestReviewRatesFromAGuardsPublishedStatusUntilItIsStale(t *testing.T) {
	g, _ := autoGuard(t, serveDetector(t))
	if err := g.WaitReady(context.Background(), 10*time.Second); err != nil {
		t.Fatal(err)
	}
	sch := runtime.NewScheme()
	if err := corev1.AddToScheme(sch); err != nil {
		t.Fatal(err)
	}
	cm := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "cigua-plugin-status", Namespace: "cigua-system"}}
	c := fake.NewClientBuilder().WithScheme(sch).WithObjects(cm).Build()
	status := &kubestate.PluginStatus{Writer: c, Reader: c, Namespace: "cigua-system", Name: "cigua-plugin-status"}
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	g.PublishPluginStatus(ctx, status, 100*time.Millisecond)

	f := coverageFixture(t, "plugins:\n  - {name: late, kind: Detector, endpoint: \"127.0.0.1:1\"}\n", "plugins:\n  - name: late\n    kind: Detector\n    version: \"0.0.1\"\n    detections: [CG-PI-001]\n    status: reference\n")
	f.Probe = noProbe
	at := time.Now()
	f.Published = func(ctx context.Context) (map[string]ports.DetectorAnswer, error) {
		return status.Read(ctx, at, PluginStatusMaxAge)
	}
	if s := publishedSources(t, f)["late"]; s.Unverified || s.Version != "1.0.0" || len(s.IDs) != 1 || s.IDs[0] != "CG-CODE-001" {
		t.Fatalf("a plugin the guard published is rated on its Describe: %+v", s)
	}
	at = time.Now().Add(PluginStatusMaxAge + time.Minute)
	if s := publishedSources(t, f)["late"]; !s.Unverified {
		t.Fatalf("a stale entry still rates the plugin as answering: %+v", s)
	}
}

// B504: the plugin index says from which score a detector reports and
// whether it lowers that to the guard's report_floor; the review flags a
// threshold below the floor of a detector that does not, and not one below
// the floor of a detector that does.
func TestReviewFlagsAThresholdBelowWhatAPluginReports(t *testing.T) {
	f := coverageFixture(t, "plugins:\n  - {name: fixed-det, kind: Detector, endpoint: \"127.0.0.1:1\"}\n  - {name: lowering-det, kind: Detector, endpoint: \"127.0.0.1:2\"}\n",
		`plugins:
  - name: fixed-det
    kind: Detector
    version: "1.0.0"
    detections: [CG-PI-001]
    reportsFrom: 0.5
    status: reference
  - name: lowering-det
    kind: Detector
    version: "1.0.0"
    detections: [CG-DLP-001]
    reportsFrom: 0.5
    readsReportFloor: true
    status: reference
`)
	b := &v1alpha1.Bundle{}
	_, pc, err := f.Inputs(context.Background(), b)
	if err != nil {
		t.Fatal(err)
	}
	rule := func(th float64) domain.DetectionRule { return domain.DetectionRule{Enabled: true, Threshold: th} }
	pc.Profiles = []domain.Profile{{Name: "p", Detections: map[domain.DetectionID]domain.DetectionRule{"CG-PI-001": rule(0.3), "CG-DLP-001": rule(0.3)}}}
	var settings []string
	for _, fd := range app.ReviewConfig(pc) {
		settings = append(settings, fd.Attributes["setting"])
	}
	if !slices.Contains(settings, "spec.detections[CG-PI-001].threshold") {
		t.Errorf("a threshold below a fixed floor is not flagged: %v", settings)
	}
	if slices.Contains(settings, "spec.detections[CG-DLP-001].threshold") {
		t.Errorf("a threshold the detector lowers its floor to is flagged: %v", settings)
	}
}

// Every replica writes the same key of a plugin: one that lost the plugin
// publishes nothing for it once its last answer is past the bound, so it does
// not overwrite the fresh entry of the replicas that still reach it (T276).
func TestGuardDoesNotPublishAnAnswerPastTheBound(t *testing.T) {
	now := time.Now()
	in := []ports.DetectorAnswer{
		{Ref: ports.DetectorRef{Name: "fresh"}, At: now.Add(-PluginStatusMaxAge)},
		{Ref: ports.DetectorRef{Name: "stale"}, At: now.Add(-PluginStatusMaxAge - time.Second)},
	}
	got := freshAnswers(in, now, PluginStatusMaxAge)
	if len(got) != 1 || got[0].Ref.Name != "fresh" {
		t.Fatalf("published %+v, want only the answer within the bound", got)
	}
	if len(in) != 2 || in[1].Ref.Name != "stale" {
		t.Fatalf("the guard's answers were changed: %+v", in)
	}
}
