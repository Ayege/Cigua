package app

import (
	"context"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

// Shadow outcomes reported to InspectContent.ShadowObserver.
const (
	ShadowAgree    = "agree"
	ShadowDisagree = "disagree"
	ShadowError    = "error"
)

// shadow evaluates every applicable shadow detector (ADR-0035) after the
// live verdict v, in the background: it never delays or changes v. For each
// shadow detector it rebuilds the detections the decision rule would have
// seen (the live ones, minus those of the detector it replaces, plus the
// shadow's own), asks the same rule, and records a shadow_disagreement event
// when the action or the fired ids differ. Content is never recorded.
func (uc *InspectContent) shadow(ctx context.Context, p domain.Profile, c domain.Content, v domain.Verdict) {
	if partial(ctx) {
		return
	}
	c.Attributes = withProfileAttributes(p, c.Attributes)
	admitted, _ := admittedRefs(p, uc.Detectors.Detectors()) // a refused shadow gets no traffic either
	refs := slices.DeleteFunc(detectorsFor(admitted, p, c, true, nil), func(r ports.DetectorRef) bool {
		return r.ShadowPercent > 0 && r.ShadowPercent < 100 && uc.roll() >= r.ShadowPercent
	})
	if len(refs) == 0 {
		return
	}
	// The request may finish (and cancel ctx) before the shadow does.
	sctx := context.WithoutCancel(ctx)
	uc.shadowWG.Add(1)
	go func() {
		defer uc.shadowWG.Done()
		for _, o := range uc.runSelected(sctx, p, c, refs) {
			uc.shadowOne(sctx, p, c, v, refByName(refs, o.name), o)
		}
	}()
}

type partialKey struct{}

// PartialInspection marks an inspection of part of a message, such as an
// intermediate window pass over a streamed response. It runs no shadow
// detectors (ADR-0035) and records no session turn (ADR-0036): the final
// pass over the whole message does both once.
func PartialInspection(ctx context.Context) context.Context {
	return context.WithValue(ctx, partialKey{}, true)
}

func partial(ctx context.Context) bool { return ctx.Value(partialKey{}) != nil }

func (uc *InspectContent) roll() int {
	if uc.ShadowRoll != nil {
		return uc.ShadowRoll()
	}
	return rand.IntN(100) // #nosec G404 -- sampling, not security
}

// WaitShadow blocks until every running shadow evaluation is done (tests and
// graceful shutdown).
func (uc *InspectContent) WaitShadow() { uc.shadowWG.Wait() }

func (uc *InspectContent) shadowOne(ctx context.Context, p domain.Profile, c domain.Content, v domain.Verdict, ref ports.DetectorRef, o detectorOutcome) {
	if o.err != nil {
		uc.observeShadow(ref.Name, ShadowError)
		return
	}
	var dets []domain.Detection
	for _, d := range v.Detections {
		if ref.Replaces == "" || d.Detector != ref.Replaces {
			dets = append(dets, d)
		}
	}
	for _, d := range o.result.Detections {
		d.Detector = ref.Name
		dets = append(dets, d)
	}
	failed := slices.DeleteFunc(slices.Clone(v.FailedDetectors), func(n string) bool { return n == ref.Replaces })
	if _, gap := coverageGap(p, nil, ref.Name, o.result); gap {
		failed = append(failed, ref.Name) // as it would be live (ADR-0046)
	}
	dets = deriveMultimodal(uc.Catalog, c, dets)
	dec, err := uc.Policy.Decide(ctx, RuleRuntimeDecision, uc.decisionInput(uc.injectionRules(p, c, dets).profile, c, dets, failed).asMap())
	if err != nil {
		uc.observeShadow(ref.Name, ShadowError)
		return
	}
	live, shadow := firedIDs(v), toIDs(toStrings(dec.Extra["fired"]))
	if dec.Action == v.Action && sameIDs(live, shadow) {
		uc.observeShadow(ref.Name, ShadowAgree)
		return
	}
	uc.observeShadow(ref.Name, ShadowDisagree)
	e := inspectionEvent(c, v)
	e.Kind, e.Detector, e.Action, e.LiveAction = domain.KindShadowDisagreement, ref.Name, dec.Action, v.Action
	e.Detections, e.Control, e.CoverageStatus, e.DecisionID = shadow, domain.ControlDetector, "", dec.ID
	e.Reasons = append([]string{
		fmt.Sprintf("shadow %s%s would %s; live %s", ref.Name, replacesNote(ref), dec.Action, v.Action),
		"live fired: " + joinIDs(live), "shadow fired: " + joinIDs(shadow)}, dec.Reasons...)
	uc.Decisions.Record(ctx, e)
}

func (uc *InspectContent) observeShadow(detector, outcome string) {
	if uc.ShadowObserver != nil {
		uc.ShadowObserver(detector, outcome)
	}
}

func refByName(refs []ports.DetectorRef, name string) ports.DetectorRef {
	for _, r := range refs {
		if r.Name == name {
			return r
		}
	}
	return ports.DetectorRef{Name: name, Shadow: true}
}

func replacesNote(r ports.DetectorRef) string {
	if r.Replaces == "" {
		return ""
	}
	return " (replacing " + r.Replaces + ")"
}

func toIDs(ss []string) []domain.DetectionID {
	out := make([]domain.DetectionID, 0, len(ss))
	for _, s := range ss {
		out = append(out, domain.DetectionID(s))
	}
	return out
}

func sameIDs(a, b []domain.DetectionID) bool {
	x, y := slices.Clone(a), slices.Clone(b)
	slices.Sort(x)
	slices.Sort(y)
	return slices.Equal(slices.Compact(x), slices.Compact(y))
}

func joinIDs(ids []domain.DetectionID) string {
	if len(ids) == 0 {
		return "none"
	}
	s := make([]string, len(ids))
	for i, id := range ids {
		s[i] = string(id)
	}
	slices.Sort(s)
	return strings.Join(s, ",")
}
