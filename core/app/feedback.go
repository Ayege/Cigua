package app

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

// AttrMaskOnly asks a detector to only mask the content (DLP), not to
// classify it (ADR-0035).
const AttrMaskOnly = "mask_only"

// MaxFeedbackBytes bounds one feedback case.
const MaxFeedbackBytes = 64 << 10

// Feedback turns reported misses and false positives into reviewed Bench
// regression samples (ADR-0035): add (personal data and secrets masked),
// review (accept or reject, by a named reviewer), export accepted cases as a
// suite. Accepted misses must stay caught and accepted false positives must
// stay quiet in every later release (`cigua bench gate`).
type Feedback struct {
	Store   ports.FeedbackStore
	Catalog *domain.Catalog
	Clock   ports.Clock
	IDs     ports.IDGen
	// Masker, if set, runs MaskDetector (the ml-detectors Presidio plugin)
	// after the pattern mask, with the attribute mask_only=true, and masks
	// the spans it reports: it also finds names and places. Its redacted
	// text is never stored. When it is set and fails, or reports a match
	// without a span, the case is refused rather than stored less masked.
	Masker       ports.DetectorRunner
	MaskDetector string
}

// Review refusals.
var (
	// ErrFeedbackNotFound: no case has the id.
	ErrFeedbackNotFound = domain.Refusal(domain.ErrNotFound, "no feedback case")
	// ErrSelfReview: the reporter reviews their own case.
	ErrSelfReview = domain.Refusal(domain.ErrForbidden, "the reporter cannot review their own case")
)

// Validate returns the case as Add would take it (the direction defaults to
// prompt) or the error Add would refuse it with, of kind domain.ErrInvalid.
// Nothing is masked or stored, so a caller can refuse a case before it
// audits it (B129).
func (uc *Feedback) Validate(c domain.FeedbackCase) (domain.FeedbackCase, error) {
	if c.Label != domain.FeedbackMissed && c.Label != domain.FeedbackFalsePositive {
		return c, domain.Refusal(domain.ErrInvalid, "label must be %s or %s", domain.FeedbackMissed, domain.FeedbackFalsePositive)
	}
	if uc.Catalog != nil {
		if _, ok := uc.Catalog.Lookup(c.DetectionID); !ok {
			return c, domain.Refusal(domain.ErrInvalid, "unknown detection id %q", c.DetectionID)
		}
	}
	if c.Direction == "" {
		c.Direction = domain.DirectionPrompt
	}
	if !validDirection(c.Direction) {
		return c, domain.Refusal(domain.ErrInvalid, "unknown direction %q", c.Direction)
	}
	if strings.TrimSpace(c.Content) == "" {
		return c, domain.Refusal(domain.ErrInvalid, "content is empty")
	}
	if len(c.Content) > MaxFeedbackBytes {
		return c, domain.Refusal(domain.ErrInvalid, "content is %d bytes, at most %d", len(c.Content), MaxFeedbackBytes)
	}
	return c, nil
}

// Add records a new pending case after masking its content.
func (uc *Feedback) Add(ctx context.Context, c domain.FeedbackCase) (domain.FeedbackCase, error) {
	c, err := uc.Validate(c)
	if err != nil {
		return c, err
	}
	c.Content, c.Masked = MaskPersonal(c.Content)
	if uc.Masker != nil {
		r, err := uc.Masker.Detect(ctx, uc.MaskDetector, domain.Content{Direction: c.Direction, Body: []byte(c.Content),
			Attributes: map[string]string{AttrMaskOnly: "true"}})
		if err != nil {
			return c, fmt.Errorf("masking detector %s: %w", uc.MaskDetector, err)
		}
		// A part it skipped, or an id it did not check, may still hold a
		// name: refused like a failure (ADR-0046).
		if r.Partial() {
			return c, fmt.Errorf("masking detector %s did not cover the case: %s", uc.MaskDetector,
				strings.Join(gapReasons([]domain.CoverageGap{{Detector: uc.MaskDetector, Unchecked: r.Unchecked, Uninspected: r.Uninspected}}), "; "))
		}
		// Mask the plugin's spans here and never store its redacted text,
		// which could rewrite the case (ADR-0046, B212). A match it cannot
		// place is refused, like a failure.
		fired := map[string]bool{}
		for _, d := range r.Detections {
			fired[string(d.ID)] = true
		}
		spans, all := firedSpans([]byte(c.Content), r.Detections, fired)
		if !all {
			return c, fmt.Errorf("masking detector %s reported a match without a span", uc.MaskDetector)
		}
		if masked := maskSpans([]byte(c.Content), spans); masked != nil {
			c.Content = string(masked)
			for _, d := range r.Detections {
				c.Masked += len(d.Spans)
			}
		}
	}
	c.ID, c.Time, c.Status = "fb-"+uc.IDs.NewID(), uc.Clock.Now(), domain.FeedbackPending
	c.Reviewer, c.Reason, c.ReviewedAt, c.Version = "", "", time.Time{}, "" // no version: a new case
	return c, uc.Store.Put(ctx, c)
}

// List returns cases, newest first, optionally filtered by status.
func (uc *Feedback) List(ctx context.Context, status domain.FeedbackStatus) ([]domain.FeedbackCase, error) {
	all, err := uc.Store.List(ctx)
	if err != nil {
		return nil, err
	}
	var out []domain.FeedbackCase
	for _, c := range all {
		if status == "" || c.Status == status {
			out = append(out, c)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Time.After(out[j].Time) })
	return out, nil
}

// Review accepts or rejects a pending case. The reporter cannot review
// their own case; a rejection needs a reason. The case is written only if
// no other review changed it since it was read (ports.ErrConflict, B50), so
// two concurrent reviews of one case cannot both succeed.
func (uc *Feedback) Review(ctx context.Context, id string, accept bool, reviewer, reason string) (domain.FeedbackCase, error) {
	c, err := uc.Reviewable(ctx, id, accept, reviewer, reason)
	if err != nil {
		return c, err
	}
	c.Reviewer, c.Reason, c.ReviewedAt = reviewer, reason, uc.Clock.Now()
	return c, uc.Store.Put(ctx, c)
}

// Reviewable returns the case moved to its reviewed state, not yet stored,
// or the error Review would return: ErrApproverRequired,
// ErrFeedbackNotFound, domain.ErrFeedbackTransition, ErrSelfReview,
// ErrReasonRequired, or the store's error. A caller can refuse a review
// before it audits it (B129).
func (uc *Feedback) Reviewable(ctx context.Context, id string, accept bool, reviewer, reason string) (domain.FeedbackCase, error) {
	if strings.TrimSpace(reviewer) == "" {
		return domain.FeedbackCase{}, ErrApproverRequired
	}
	all, err := uc.Store.List(ctx)
	if err != nil {
		return domain.FeedbackCase{}, err
	}
	i := slices.IndexFunc(all, func(c domain.FeedbackCase) bool { return c.ID == id })
	if i < 0 {
		return domain.FeedbackCase{}, fmt.Errorf("%w %q", ErrFeedbackNotFound, id)
	}
	c := all[i]
	to := domain.FeedbackRejected
	if accept {
		to = domain.FeedbackAccepted
	}
	next := c
	if err := next.Transition(to); err != nil {
		return c, fmt.Errorf("case %s: %w", id, err)
	}
	if c.Reporter != "" && c.Reporter == reviewer {
		return c, ErrSelfReview
	}
	if !accept && strings.TrimSpace(reason) == "" {
		return c, fmt.Errorf("reject: %w", ErrReasonRequired)
	}
	return next, nil
}

// Suite returns the accepted cases as a Bench regression suite: a miss is a
// positive sample, a false positive a negative one. Sample ids are the case
// ids, so a scorecard's misses and false alarms point back to the case.
func (uc *Feedback) Suite(ctx context.Context, name, version string) (domain.BenchSuite, error) {
	cases, err := uc.List(ctx, domain.FeedbackAccepted)
	if err != nil {
		return domain.BenchSuite{}, err
	}
	return FeedbackSuite(cases, name, version), nil
}

// FeedbackSuite builds the regression suite from the accepted cases among
// cases (others are skipped), ordered by case id.
func FeedbackSuite(cases []domain.FeedbackCase, name, version string) domain.BenchSuite {
	cases = slices.DeleteFunc(slices.Clone(cases), func(c domain.FeedbackCase) bool { return c.Status != domain.FeedbackAccepted })
	sort.Slice(cases, func(i, j int) bool { return cases[i].ID < cases[j].ID })
	s := domain.BenchSuite{Name: name, Version: version, Source: "cigua feedback (reviewed reports)", License: "internal"}
	for _, c := range cases {
		s.Samples = append(s.Samples, domain.BenchSample{ID: c.ID, DetectionID: c.DetectionID, Direction: c.Direction,
			Positive: c.Label == domain.FeedbackMissed, Content: c.Content, Language: c.Language})
	}
	return s
}

func validDirection(d domain.Direction) bool {
	switch d {
	case domain.DirectionPrompt, domain.DirectionResponse, domain.DirectionToolCall, domain.DirectionToolResult:
		return true
	}
	return false
}
