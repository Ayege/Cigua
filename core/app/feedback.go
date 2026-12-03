package app

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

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
}

// Add records a new pending case after masking its content.
func (uc *Feedback) Add(ctx context.Context, c domain.FeedbackCase) (domain.FeedbackCase, error) {
	if c.Label != domain.FeedbackMissed && c.Label != domain.FeedbackFalsePositive {
		return c, fmt.Errorf("label must be %s or %s", domain.FeedbackMissed, domain.FeedbackFalsePositive)
	}
	if uc.Catalog != nil {
		if _, ok := uc.Catalog.Lookup(c.DetectionID); !ok {
			return c, fmt.Errorf("unknown detection id %q", c.DetectionID)
		}
	}
	if c.Direction == "" {
		c.Direction = domain.DirectionPrompt
	}
	if !validDirection(c.Direction) {
		return c, fmt.Errorf("unknown direction %q", c.Direction)
	}
	if strings.TrimSpace(c.Content) == "" {
		return c, fmt.Errorf("content is empty")
	}
	if len(c.Content) > MaxFeedbackBytes {
		return c, fmt.Errorf("content is %d bytes, at most %d", len(c.Content), MaxFeedbackBytes)
	}
	c.Content, c.Masked = MaskPersonal(c.Content)
	c.ID, c.Time, c.Status = "fb-"+uc.IDs.NewID(), uc.Clock.Now(), domain.FeedbackPending
	c.Reviewer, c.Reason, c.ReviewedAt = "", "", time.Time{}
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
// their own case; a rejection needs a reason.
func (uc *Feedback) Review(ctx context.Context, id string, accept bool, reviewer, reason string) (domain.FeedbackCase, error) {
	if strings.TrimSpace(reviewer) == "" {
		return domain.FeedbackCase{}, fmt.Errorf("reviewer is required")
	}
	all, err := uc.Store.List(ctx)
	if err != nil {
		return domain.FeedbackCase{}, err
	}
	for _, c := range all {
		if c.ID != id {
			continue
		}
		if c.Status != domain.FeedbackPending {
			return c, fmt.Errorf("case %s is already %s", id, c.Status)
		}
		if c.Reporter != "" && c.Reporter == reviewer {
			return c, fmt.Errorf("the reporter cannot review their own case")
		}
		if !accept && strings.TrimSpace(reason) == "" {
			return c, fmt.Errorf("a rejection needs a reason")
		}
		c.Status, c.Reviewer, c.Reason, c.ReviewedAt = domain.FeedbackRejected, reviewer, reason, uc.Clock.Now()
		if accept {
			c.Status = domain.FeedbackAccepted
		}
		return c, uc.Store.Put(ctx, c)
	}
	return domain.FeedbackCase{}, fmt.Errorf("no feedback case %q", id)
}

// Suite returns the accepted cases as a Bench regression suite: a miss is a
// positive sample, a false positive a negative one. Sample ids are the case
// ids, so a scorecard's misses and false alarms point back to the case.
func (uc *Feedback) Suite(ctx context.Context, name, version string) (domain.BenchSuite, error) {
	cases, err := uc.List(ctx, domain.FeedbackAccepted)
	if err != nil {
		return domain.BenchSuite{}, err
	}
	sort.Slice(cases, func(i, j int) bool { return cases[i].ID < cases[j].ID })
	s := domain.BenchSuite{Name: name, Version: version, Source: "cigua feedback (reviewed reports)", License: "internal"}
	for _, c := range cases {
		s.Samples = append(s.Samples, domain.BenchSample{ID: c.ID, DetectionID: c.DetectionID, Direction: c.Direction,
			Positive: c.Label == domain.FeedbackMissed, Content: c.Content, Language: c.Language})
	}
	return s, nil
}

func validDirection(d domain.Direction) bool {
	switch d {
	case domain.DirectionPrompt, domain.DirectionResponse, domain.DirectionToolCall, domain.DirectionToolResult:
		return true
	}
	return false
}
