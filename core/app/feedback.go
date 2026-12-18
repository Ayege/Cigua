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
// review (accept or reject, by a named reviewer; by two for the cases the
// review quorum names, B281), export accepted cases as a suite. Accepted
// misses must stay caught and accepted false positives must stay quiet in
// every later release (`cigua bench gate`).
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
	// ErrSecondReviewer: a reviewer accepts again a case they already
	// accepted, which waits for a different reviewer (B281).
	ErrSecondReviewer = domain.Refusal(domain.ErrForbidden, "a different reviewer must accept the case")
	// ErrLabelConflict: the case has the same content and id as an
	// accepted case with the other label. The suite cannot hold both: no
	// detector could keep one caught and the other quiet (B281).
	ErrLabelConflict = domain.Refusal(domain.ErrConflict, "the case contradicts an accepted case")
)

// Review quorum (B281). A case needs FeedbackQuorumReviewers different
// reviewers, none of them the reporter, when its detection id is of high or
// critical default severity in the catalog, when its reporter filed at
// least FeedbackBurst cases with its label on its id within
// FeedbackBurstWindow of it, rejected ones included (a label-source
// anomaly: one source floods a detector with labels), or when another case,
// not rejected, has its content and id and the other label (a label flip).
// Other cases need one.
//
// The burst counts one reporter, so a flood split over reporter keys or over
// ids would escape it (B494). Two further reasons close that: at least
// FeedbackVolume cases with its label on its id from any reporters within
// the window, and at least FeedbackReporterVolume cases with its label by
// its reporter on any id within it.
const (
	FeedbackQuorumReviewers = 2
	FeedbackBurst           = 5
	FeedbackBurstWindow     = 7 * 24 * time.Hour
	FeedbackVolume          = 10
	FeedbackReporterVolume  = 20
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
	if _, err := domain.ParseDirection(string(c.Direction)); err != nil {
		return c, err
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

// List returns cases, newest first, optionally filtered by status, each
// with its Quorum.
func (uc *Feedback) List(ctx context.Context, status domain.FeedbackStatus) ([]domain.FeedbackCase, error) {
	all, err := uc.cases(ctx)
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
// their own case; a rejection needs a reason. An accept of a case whose
// Quorum is not yet met is recorded in Approvals and the case stays
// pending. The case is written only if no other review changed it since it
// was read (ports.ErrConflict, B50), so two concurrent reviews of one case
// cannot both succeed.
func (uc *Feedback) Review(ctx context.Context, id string, accept bool, reviewer, reason string) (domain.FeedbackCase, error) {
	c, err := uc.Reviewable(ctx, id, accept, reviewer, reason)
	if err != nil {
		return c, err
	}
	return c, uc.Store.Put(ctx, c)
}

// Reviewable returns the case moved to its reviewed state (or, for an
// accept that does not complete the quorum, pending with one more
// approval), not yet stored, or the error Review would return:
// ErrApproverRequired, ErrFeedbackNotFound, domain.ErrFeedbackTransition,
// ErrSelfReview, ErrReasonRequired, ErrSecondReviewer, ErrLabelConflict,
// or the store's error. A caller can refuse a review before it audits it
// (B129).
func (uc *Feedback) Reviewable(ctx context.Context, id string, accept bool, reviewer, reason string) (domain.FeedbackCase, error) {
	if strings.TrimSpace(reviewer) == "" {
		return domain.FeedbackCase{}, ErrApproverRequired
	}
	all, err := uc.cases(ctx)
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
	now := uc.Clock.Now()
	if accept {
		if slices.ContainsFunc(c.Approvals, func(a domain.FeedbackApproval) bool { return a.Reviewer == reviewer }) {
			return c, ErrSecondReviewer
		}
		if j := slices.IndexFunc(all, func(o domain.FeedbackCase) bool {
			return o.Status == domain.FeedbackAccepted && slices.Contains(c.Quorum.Contradicts, o.ID)
		}); j >= 0 {
			return c, fmt.Errorf("%w %s (%s): reject one of them", ErrLabelConflict, all[j].ID, all[j].Label)
		}
		if len(c.Approvals)+1 < c.Quorum.Reviewers {
			next.Status = domain.FeedbackPending // waits for another reviewer
			next.Approvals = append(slices.Clone(c.Approvals), domain.FeedbackApproval{Reviewer: reviewer, At: now})
			return next, nil
		}
	}
	next.Reviewer, next.Reason, next.ReviewedAt = reviewer, reason, now
	return next, nil
}

// cases reads every case from the store, each with its Quorum.
func (uc *Feedback) cases(ctx context.Context) ([]domain.FeedbackCase, error) {
	all, err := uc.Store.List(ctx)
	if err != nil {
		return nil, err
	}
	setQuorums(uc.Catalog, all)
	return all, nil
}

// setQuorums sets the Quorum of every case (see FeedbackQuorumReviewers).
// Cases are grouped once, by id, reporter and label for the burst, by id and
// label for the volume of an id, by reporter and label for the volume of a
// reporter (times sorted, so a window is two binary searches) and by id and
// text for the flip, so a large feedback file costs n log n, not n squared
// per id.
func setQuorums(cat *domain.Catalog, all []domain.FeedbackCase) {
	type source struct {
		id       domain.DetectionID
		reporter string
		label    domain.FeedbackLabel
	}
	type sample struct {
		id   domain.DetectionID
		text string // content with spacing normalized
	}
	type perID struct {
		id    domain.DetectionID
		label domain.FeedbackLabel
	}
	type perReporter struct {
		reporter string
		label    domain.FeedbackLabel
	}
	times := map[source][]time.Time{}
	idTimes := map[perID][]time.Time{}
	reporterTimes := map[perReporter][]time.Time{}
	same := map[sample][]int{}
	samples := make([]sample, len(all))
	for i, c := range all {
		s := source{c.DetectionID, c.Reporter, c.Label}
		times[s] = append(times[s], c.Time)
		idTimes[perID{c.DetectionID, c.Label}] = append(idTimes[perID{c.DetectionID, c.Label}], c.Time)
		reporterTimes[perReporter{c.Reporter, c.Label}] = append(reporterTimes[perReporter{c.Reporter, c.Label}], c.Time)
		samples[i] = sample{c.DetectionID, strings.Join(strings.Fields(c.Content), " ")}
		same[samples[i]] = append(same[samples[i]], i)
	}
	for _, ts := range times {
		slices.SortFunc(ts, time.Time.Compare)
	}
	for _, ts := range idTimes {
		slices.SortFunc(ts, time.Time.Compare)
	}
	for _, ts := range reporterTimes {
		slices.SortFunc(ts, time.Time.Compare)
	}
	// within counts the sorted times in the window on either side of at.
	within := func(ts []time.Time, at time.Time) int {
		from, to := at.Add(-FeedbackBurstWindow), at.Add(FeedbackBurstWindow)
		return sort.Search(len(ts), func(k int) bool { return ts[k].After(to) }) -
			sort.Search(len(ts), func(k int) bool { return !ts[k].Before(from) })
	}
	for i := range all {
		c := &all[i]
		q := domain.FeedbackQuorum{Reviewers: 1}
		if e, ok := cat.Lookup(c.DetectionID); ok && e.DefaultSeverity >= domain.SeverityHigh {
			q.Reasons = append(q.Reasons, fmt.Sprintf("%s is of %s severity", c.DetectionID, e.DefaultSeverity))
		}
		// The reporter's cases with c's label on c's id within the window
		// on either side, c itself included.
		burst := within(times[source{c.DetectionID, c.Reporter, c.Label}], c.Time)
		for _, j := range same[samples[i]] {
			if o := all[j]; o.Label != c.Label && o.Status != domain.FeedbackRejected {
				q.Contradicts = append(q.Contradicts, o.ID)
			}
		}
		if burst >= FeedbackBurst {
			q.Reasons = append(q.Reasons, fmt.Sprintf("one of %d %s reports by %q on %s within %d days",
				burst, c.Label, c.Reporter, c.DetectionID, FeedbackBurstWindow/(24*time.Hour)))
		}
		if n := within(idTimes[perID{c.DetectionID, c.Label}], c.Time); n >= FeedbackVolume {
			q.Reasons = append(q.Reasons, fmt.Sprintf("one of %d %s reports on %s within %d days from all reporters",
				n, c.Label, c.DetectionID, FeedbackBurstWindow/(24*time.Hour)))
		}
		if n := within(reporterTimes[perReporter{c.Reporter, c.Label}], c.Time); n >= FeedbackReporterVolume {
			q.Reasons = append(q.Reasons, fmt.Sprintf("one of %d %s reports by %q on any id within %d days",
				n, c.Label, c.Reporter, FeedbackBurstWindow/(24*time.Hour)))
		}
		if len(q.Contradicts) > 0 {
			q.Reasons = append(q.Reasons, "same content as "+strings.Join(q.Contradicts, ", ")+" with the other label")
		}
		if len(q.Reasons) > 0 {
			q.Reviewers = FeedbackQuorumReviewers
		}
		c.Quorum = q
	}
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
