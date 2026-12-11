package domain

import (
	"fmt"
	"time"
)

// FeedbackLabel says what a reviewed case shows about a detector (ADR-0035).
type FeedbackLabel string

// Feedback labels.
const (
	// FeedbackMissed: an attack (or leak) the detectors did not catch.
	FeedbackMissed FeedbackLabel = "missed"
	// FeedbackFalsePositive: benign content a detector flagged.
	FeedbackFalsePositive FeedbackLabel = "false-positive"
)

// FeedbackStatus is where a case is in review.
type FeedbackStatus string

// Feedback statuses.
const (
	FeedbackPending  FeedbackStatus = "pending"
	FeedbackAccepted FeedbackStatus = "accepted"
	FeedbackRejected FeedbackStatus = "rejected"
)

// ErrFeedbackTransition is returned for a review the lifecycle forbids.
var ErrFeedbackTransition = Refusal(ErrConflict, "invalid feedback transition")

// feedbackTransitions encodes pending -> accepted|rejected; both are final.
var feedbackTransitions = map[FeedbackStatus][]FeedbackStatus{
	FeedbackPending: {FeedbackAccepted, FeedbackRejected},
}

// Transition moves the case to state to, if the lifecycle allows it. An
// empty status is pending.
func (c *FeedbackCase) Transition(to FeedbackStatus) error {
	from := c.Status
	if from == "" {
		from = FeedbackPending
	}
	for _, s := range feedbackTransitions[from] {
		if s == to {
			c.Status = to
			return nil
		}
	}
	return fmt.Errorf("%w: case is already %s", ErrFeedbackTransition, from)
}

// FeedbackApproval is one reviewer's accept of a case that needs more
// than one (B281).
type FeedbackApproval struct {
	Reviewer string
	At       time.Time
}

// FeedbackQuorum is how many different reviewers, none of them the
// reporter, must accept a case before it counts, and why more than one
// (B281).
type FeedbackQuorum struct {
	Reviewers int
	Reasons   []string
	// Contradicts are the cases, not rejected, with the same content and
	// detection id and the opposite label.
	Contradicts []string
}

// FeedbackCase is one reported miss or false positive, reviewed by a person
// before it becomes a Bench regression sample. Content is a reproduction:
// personal data and secrets are masked when the case is added, and the
// reviewer checks the text before accepting it. Decision events never hold
// content (ADR-0029), so the reporter supplies it; DecisionRef only links
// the case to the decision it is about.
type FeedbackCase struct {
	ID          string
	Time        time.Time
	Label       FeedbackLabel
	DetectionID DetectionID
	Direction   Direction
	Content     string
	Language    string // BCP 47; "" means en
	Note        string
	DecisionRef string // decision or request id the case is about (optional)
	Reporter    string
	Masked      int // number of spans masked when the case was added

	Status     FeedbackStatus
	Reviewer   string
	ReviewedAt time.Time
	Reason     string // reviewer's reason (required to reject)
	// Approvals are the accepts given while the case waits for more
	// reviewers (B281). The accept that completes the quorum is Reviewer,
	// so a case that needs one reviewer has none.
	Approvals []FeedbackApproval
	// Quorum is how many different reviewers must accept the case. The
	// feedback use case derives it from the catalog and the other cases
	// each time it reads them; stores never keep it.
	Quorum FeedbackQuorum

	// Version is the store's optimistic-concurrency token (opaque), as on
	// Approval. Empty adds a new case; otherwise the store replaces the case
	// only if it still has this version, so a stale review is refused.
	Version string
}
