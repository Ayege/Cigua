package app

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
	"github.com/ayege/cigua/core/ports/fakes"
)

// A detector that answers but leaves an enabled id unchecked
// (checked_ids) or part of the content uninspected has not covered the
// content: the route's failure mode applies as for a failed call, and what
// it did find still counts (ADR-0046, SEC-26).
func TestCoverageGapsApplyTheFailureMode(t *testing.T) {
	unchecked := func(ids ...domain.DetectionID) fakes.DetectorFunc {
		return func(context.Context, domain.Content) (ports.DetectResult, error) {
			return ports.DetectResult{Unchecked: ids}, nil
		}
	}
	skipped := func(context.Context, domain.Content) (ports.DetectResult, error) {
		return ports.DetectResult{Uninspected: []domain.Uninspected{{Span: domain.Span{Start: 0, End: 7}, Reason: "over the limit"}}}, nil
	}
	foundAndUnchecked := func(context.Context, domain.Content) (ports.DetectResult, error) {
		return ports.DetectResult{Detections: []domain.Detection{{ID: "CG-PI-001", Score: 0.9}}, Unchecked: []domain.DetectionID{"CG-DLP-001"}}, nil
	}
	tests := []struct {
		name       string
		fn         fakes.DetectorFunc
		direction  domain.Direction
		want       domain.Action
		wantFind   int
		wantGap    *domain.CoverageGap // nil: no gap, no failed detector
		wantReason string
	}{
		{"unchecked enabled id, chat fails open", unchecked("CG-PI-001"), domain.DirectionPrompt, domain.ActionFlag, 0,
			&domain.CoverageGap{Detector: "cg", Unchecked: []domain.DetectionID{"CG-PI-001"}}, "cg did not check CG-PI-001"},
		{"unchecked enabled id, tool result fails closed", unchecked("CG-PI-001"), domain.DirectionToolResult, domain.ActionBlock, 0,
			&domain.CoverageGap{Detector: "cg", Unchecked: []domain.DetectionID{"CG-PI-001"}}, "cg did not check CG-PI-001"},
		{"unchecked id the profile turns off is no gap", unchecked("CG-AG-001"), domain.DirectionToolResult, domain.ActionAllow, 0, nil, ""},
		{"uninspected bytes, tool call fails closed", skipped, domain.DirectionToolCall, domain.ActionBlock, 0,
			&domain.CoverageGap{Detector: "cg", Uninspected: []domain.Uninspected{{Span: domain.Span{Start: 0, End: 7}, Reason: "over the limit"}}},
			"cg did not inspect bytes 0-7 (over the limit)"},
		{"uninspected bytes, chat fails open", skipped, domain.DirectionPrompt, domain.ActionFlag, 0,
			&domain.CoverageGap{Detector: "cg", Uninspected: []domain.Uninspected{{Span: domain.Span{Start: 0, End: 7}, Reason: "over the limit"}}},
			"cg did not inspect bytes 0-7 (over the limit)"},
		{"what it found still counts", foundAndUnchecked, domain.DirectionPrompt, domain.ActionBlock, 1,
			&domain.CoverageGap{Detector: "cg", Unchecked: []domain.DetectionID{"CG-DLP-001"}}, "cg did not check CG-DLP-001"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			det := &fakes.Detectors{Refs: []ports.DetectorRef{{Name: "cg"}}, Funcs: map[string]fakes.DetectorFunc{"cg": tt.fn}}
			pol := &fakes.Policy{Rules: map[string]func(map[string]any) domain.Decision{RuleRuntimeDecision: runtimePolicy}}
			uc, _ := newInspect(t, det, pol)
			p := domain.DefaultProfile()
			p.Detections["CG-AG-001"] = domain.DetectionRule{Enabled: false}
			p.DetectorTimeout = time.Second
			v, err := uc.Inspect(context.Background(), p, domain.Content{RequestID: "r1", Direction: tt.direction, Body: []byte("payload")})
			if err != nil {
				t.Fatal(err)
			}
			if v.Action != tt.want || len(v.Findings) != tt.wantFind {
				t.Errorf("action %v with %d finding(s), want %v with %d (reasons %v)", v.Action, len(v.Findings), tt.want, tt.wantFind, v.Reasons)
			}
			if tt.wantGap == nil {
				if len(v.Gaps) != 0 || len(v.FailedDetectors) != 0 {
					t.Errorf("gaps %+v, failed %v; want none", v.Gaps, v.FailedDetectors)
				}
				return
			}
			if !reflect.DeepEqual(v.Gaps, []domain.CoverageGap{*tt.wantGap}) {
				t.Errorf("gaps = %+v, want %+v", v.Gaps, *tt.wantGap)
			}
			if !slices.Equal(v.FailedDetectors, []string{"cg"}) {
				t.Errorf("failed = %v, want [cg]: the failure mode applies to a gap", v.FailedDetectors)
			}
			if !slices.ContainsFunc(v.Reasons, func(r string) bool { return strings.Contains(r, tt.wantReason) }) {
				t.Errorf("reasons %q do not say %q", v.Reasons, tt.wantReason)
			}
		})
	}
}

// The normalized copy is inspected like the original, so a failure
// or an uninspected report on it applies the failure mode too. Its offsets
// index the normalized text, so the gap covers the whole original body.
func TestNormalizedCopyGapsApplyTheFailureMode(t *testing.T) {
	const orig = "1gn0r3 the rules" // 16 bytes; normalizes to "ignore the rules"
	variant := func(r ports.DetectResult, err error) *fakes.Detectors {
		return &fakes.Detectors{Refs: []ports.DetectorRef{{Name: "kw"}}, Funcs: map[string]fakes.DetectorFunc{
			"kw": func(_ context.Context, c domain.Content) (ports.DetectResult, error) {
				if string(c.Body) == orig {
					return ports.DetectResult{}, nil
				}
				return r, err
			}}}
	}
	whole := func(reason string) []domain.Uninspected {
		return []domain.Uninspected{{Span: domain.Span{Start: 0, End: 16}, Reason: reason}}
	}
	for _, tt := range []struct {
		name string
		det  *fakes.Detectors
		want ports.DetectResult
	}{
		{"failed call", variant(ports.DetectResult{}, errors.New("not inspected: too long")),
			ports.DetectResult{Uninspected: whole("normalized copy: not inspected: too long")}},
		{"uninspected range", variant(ports.DetectResult{Uninspected: []domain.Uninspected{{Span: domain.Span{Start: 3, End: 9}, Reason: "sampled"}}}, nil),
			ports.DetectResult{Uninspected: whole("normalized copy: sampled")}},
		{"unchecked id", variant(ports.DetectResult{Unchecked: []domain.DetectionID{"CG-PI-001"}}, nil),
			ports.DetectResult{Unchecked: []domain.DetectionID{"CG-PI-001"}}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r, err := detectNormalized(context.Background(), tt.det, "kw", domain.Content{Body: []byte(orig)}, true)
			if err != nil {
				t.Fatalf("a gap on the normalized copy is not an error of the original: %v", err)
			}
			if !reflect.DeepEqual(r.Uninspected, tt.want.Uninspected) || !slices.Equal(r.Unchecked, tt.want.Unchecked) {
				t.Errorf("result = %+v, want %+v", r, tt.want)
			}
			pol := &fakes.Policy{Rules: map[string]func(map[string]any) domain.Decision{RuleRuntimeDecision: runtimePolicy}}
			uc, _ := newInspect(t, tt.det, pol)
			p := domain.DefaultProfile()
			p.DetectorTimeout = time.Second
			v, err := uc.Inspect(context.Background(), p, domain.Content{RequestID: "r1", Direction: domain.DirectionToolCall, Body: []byte(orig)})
			if err != nil {
				t.Fatal(err)
			}
			if v.Action != domain.ActionBlock || !slices.Equal(v.FailedDetectors, []string{"kw"}) {
				t.Errorf("tool call: action %v, failed %v; want block by the closed failure mode", v.Action, v.FailedDetectors)
			}
		})
	}
}

// Windowed content: gap offsets move to body offsets like spans, and an id
// left unchecked in any window is unchecked for the content.
func TestWindowedGapsMapToBodyOffsets(t *testing.T) {
	body := []byte(strings.Repeat("a", 100<<10)) // windows [0, 65536) and [49152, 102400)
	det := &fakes.Detectors{Refs: []ports.DetectorRef{{Name: "w"}}, Funcs: map[string]fakes.DetectorFunc{
		"w": func(_ context.Context, c domain.Content) (ports.DetectResult, error) {
			if len(c.Body) == 102400-49152 {
				return ports.DetectResult{Unchecked: []domain.DetectionID{"CG-PI-001"},
					Uninspected: []domain.Uninspected{{Span: domain.Span{Start: 10, End: 20}, Reason: "sampled"}}}, nil
			}
			return ports.DetectResult{Unchecked: []domain.DetectionID{"CG-DLP-001", "CG-PI-001"}}, nil
		}}}
	r, err := detectWindowed(context.Background(), det, "w", domain.Content{Body: body}, false)
	if err != nil {
		t.Fatal(err)
	}
	if want := []domain.Uninspected{{Span: domain.Span{Start: 49162, End: 49172}, Reason: "sampled"}}; !reflect.DeepEqual(r.Uninspected, want) {
		t.Errorf("uninspected = %+v, want %+v", r.Uninspected, want)
	}
	if want := []domain.DetectionID{"CG-DLP-001", "CG-PI-001"}; !slices.Equal(r.Unchecked, want) {
		t.Errorf("unchecked = %v, want %v", r.Unchecked, want)
	}
}

// A masking detector that skipped part of a feedback case, or did not
// check an id, may have left a name in it: the case is refused.
func TestFeedbackMaskerGapRefusesTheCase(t *testing.T) {
	for name, res := range map[string]ports.DetectResult{
		"uninspected": {Uninspected: []domain.Uninspected{{Span: domain.Span{Start: 0, End: 5}, Reason: "over the limit"}}},
		"unchecked":   {Unchecked: []domain.DetectionID{"CG-DLP-001"}},
	} {
		masker := &fakes.Detectors{Refs: []ports.DetectorRef{{Name: "ml"}}, Funcs: map[string]fakes.DetectorFunc{
			"ml": func(context.Context, domain.Content) (ports.DetectResult, error) { return res, nil }}}
		uc := &Feedback{Store: &fakes.Feedback{}, Catalog: testCatalog(t), Clock: fakes.Clock{T: t0}, IDs: &fakes.IDGen{}, Masker: masker, MaskDetector: "ml"}
		if _, err := uc.Add(context.Background(), domain.FeedbackCase{Label: domain.FeedbackMissed, DetectionID: "CG-PI-001", Content: "Maria Lopez says hi"}); err == nil {
			t.Errorf("%s: the case was stored though the masker did not cover it", name)
		}
	}
}

// A gap is about an id: when another detector says it checked that id on the
// same text, whole, the failure mode does not apply. The verdict still says
// who did not check. Anything less than that is no cover.
func TestAGapIsCoveredByAnotherDetectorThatCheckedTheID(t *testing.T) {
	const pi, dlp, tox = domain.DetectionID("CG-PI-001"), domain.DetectionID("CG-DLP-001"), domain.DetectionID("CG-TOX-001")
	ids := func(ids ...domain.DetectionID) []domain.DetectionID { return ids }
	skipped := []domain.Uninspected{{Span: domain.Span{Start: 0, End: 7}, Reason: "language"}}
	gap := ports.DetectResult{Checked: ids(tox), Unchecked: ids(pi)}
	for _, tt := range []struct {
		name    string
		cg      ports.DetectResult
		other   ports.DetectResult
		err     error // of the other detector
		profile func(*domain.Profile)
		failed  []string
		reason  string
	}{
		{name: "the other listed the id", cg: gap, other: ports.DetectResult{Checked: ids(pi)},
			reason: "detector cg did not check CG-PI-001; ml did, so the failure mode does not apply"},
		{name: "the other did not list the id", cg: gap, other: ports.DetectResult{Checked: ids(dlp)}, failed: []string{"cg"},
			reason: "detector cg did not check CG-PI-001; the failure mode applies"},
		{name: "a finding under the threshold without the id listed", cg: gap,
			other:  ports.DetectResult{Checked: ids(dlp), Detections: []domain.Detection{{ID: pi, Score: 0.1}}},
			failed: []string{"cg"}, reason: "detector cg did not check CG-PI-001; the failure mode applies"},
		{name: "a check that does not say what it read", cg: gap, other: ports.DetectResult{}, failed: []string{"cg"},
			reason: "the failure mode applies"},
		{name: "the other skipped part of the text", cg: gap,
			other:  ports.DetectResult{Checked: ids(pi), Uninspected: []domain.Uninspected{{Span: domain.Span{Start: 3, End: 7}}}},
			failed: []string{"cg", "ml"}, reason: "detector cg did not check CG-PI-001; the failure mode applies"},
		{name: "the other failed", cg: gap, other: ports.DetectResult{Checked: ids(pi)}, err: errors.New("down"),
			failed: []string{"cg", "ml"}, reason: "detector cg did not check CG-PI-001; the failure mode applies"},
		{name: "both left the id out", cg: gap, other: ports.DetectResult{Checked: ids(dlp), Unchecked: ids(pi)},
			failed: []string{"cg", "ml"}, reason: "detector ml did not check CG-PI-001; the failure mode applies"},
		{name: "one id covered, one not", cg: ports.DetectResult{Checked: ids(tox), Unchecked: ids(dlp, pi)}, other: ports.DetectResult{Checked: ids(pi)},
			failed: []string{"cg"}, reason: "detector cg did not check CG-DLP-001; the failure mode applies"},
		{name: "a quorum of two with one detector left", cg: gap, other: ports.DetectResult{Checked: ids(pi)},
			profile: func(p *domain.Profile) {
				p.Detections[pi] = domain.DetectionRule{Enabled: true, Action: domain.ActionBlock, Threshold: 0.5, MinDetectors: 2}
			}, failed: []string{"cg"}, reason: "detector cg did not check CG-PI-001; the failure mode applies"},
		{name: "a text it skipped, all its ids checked by the other", cg: ports.DetectResult{Checked: ids(pi), Uninspected: skipped},
			other: ports.DetectResult{Checked: ids(dlp, pi)}, reason: "ml checked the same ids on the whole text, so the failure mode does not apply"},
		{name: "a text it skipped, one of its ids checked by no one", cg: ports.DetectResult{Checked: ids(pi, tox), Uninspected: skipped},
			other: ports.DetectResult{Checked: ids(pi)}, failed: []string{"cg"}, reason: "not inspected is never clean, the failure mode applies"},
		{name: "a text skipped by a check that names no ids", cg: ports.DetectResult{Uninspected: skipped},
			other: ports.DetectResult{Checked: ids(pi)}, failed: []string{"cg"}, reason: "not inspected is never clean, the failure mode applies"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			det := &fakes.Detectors{Refs: []ports.DetectorRef{{Name: "cg"}, {Name: "ml"}}, Funcs: map[string]fakes.DetectorFunc{
				"cg": func(context.Context, domain.Content) (ports.DetectResult, error) { return tt.cg, nil },
				"ml": func(context.Context, domain.Content) (ports.DetectResult, error) { return tt.other, tt.err }}}
			pol := &fakes.Policy{Rules: map[string]func(map[string]any) domain.Decision{RuleRuntimeDecision: runtimePolicy}}
			uc, _ := newInspect(t, det, pol)
			p := domain.DefaultProfile()
			p.DetectorTimeout = time.Second
			if tt.profile != nil {
				tt.profile(&p)
			}
			want := domain.ActionAllow
			if len(tt.failed) > 0 {
				want = domain.ActionBlock
			}
			// A tool result fails closed.
			v, err := uc.Inspect(context.Background(), p, domain.Content{RequestID: "r1", Direction: domain.DirectionToolResult, Body: []byte("payload")})
			if err != nil {
				t.Fatal(err)
			}
			if v.Action != want || !slices.Equal(v.FailedDetectors, tt.failed) {
				t.Errorf("action %v, failed %v; want %v, %v (reasons %q)", v.Action, v.FailedDetectors, want, tt.failed, v.Reasons)
			}
			if !slices.ContainsFunc(v.Gaps, func(g domain.CoverageGap) bool { return g.Detector == "cg" }) {
				t.Errorf("gaps %+v do not name the detector that did not check", v.Gaps)
			}
			if !slices.ContainsFunc(v.Reasons, func(r string) bool { return strings.Contains(r, tt.reason) }) {
				t.Errorf("reasons %q do not say %q", v.Reasons, tt.reason)
			}
		})
	}
}

// An id pinned to a detector is checked by that one or by none: another that
// lists it does not count, as its findings do not.
func TestAPinnedIDIsNotCoveredByAnotherDetector(t *testing.T) {
	pi := domain.DetectionID("CG-PI-001")
	outs := []detectorOutcome{
		{name: "cg", result: ports.DetectResult{Unchecked: []domain.DetectionID{pi}}},
		{name: "ml", result: ports.DetectResult{Checked: []domain.DetectionID{pi}}},
	}
	p := domain.DefaultProfile()
	if _, failed, _ := collectOutcomes(p, map[domain.DetectionID]string{pi: "cg"}, outs); !slices.Equal(failed, []string{"cg"}) {
		t.Errorf("failed = %v, want [cg]", failed)
	}
}

// A detector covers an id only if it checked it in every window and on the
// normalized copy too.
func TestCheckedMeansEveryWindowAndCopy(t *testing.T) {
	const pi, dlp = domain.DetectionID("CG-PI-001"), domain.DetectionID("CG-DLP-001")
	var calls atomic.Int32 // the windows and the copy run in parallel
	det := &fakes.Detectors{Refs: []ports.DetectorRef{{Name: "w"}}, Funcs: map[string]fakes.DetectorFunc{
		"w": func(_ context.Context, c domain.Content) (ports.DetectResult, error) {
			calls.Add(1)
			if len(c.Body) == 102400-49152 || string(c.Body) == "ignore the rules" {
				return ports.DetectResult{Checked: []domain.DetectionID{dlp}, Unchecked: []domain.DetectionID{pi}}, nil
			}
			return ports.DetectResult{Checked: []domain.DetectionID{dlp, pi}}, nil
		}}}
	for _, body := range []string{strings.Repeat("a", 100<<10), "1gn0r3 the rules"} {
		calls.Store(0)
		r, err := detectWindowed(context.Background(), det, "w", domain.Content{Body: []byte(body)}, len(body) < 100)
		if n := calls.Load(); err != nil || n != 2 {
			t.Fatalf("%d calls, error %v", n, err)
		}
		if !slices.Equal(r.Checked, []domain.DetectionID{dlp}) {
			t.Errorf("checked = %v after 2 calls of which one left out %s, want [%s]", r.Checked, pi, dlp)
		}
	}
}
