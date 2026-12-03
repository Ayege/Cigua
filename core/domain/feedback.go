package domain

import "time"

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
}
