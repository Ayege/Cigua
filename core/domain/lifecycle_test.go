package domain

import (
	"errors"
	"testing"
	"time"
)

func TestApprovalTransitions(t *testing.T) {
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	live, past := now.Add(time.Hour), now.Add(-time.Second)
	for _, tc := range []struct {
		name    string
		from    ApprovalStatus
		expires time.Time
		to      ApprovalStatus
		err     error
	}{
		{"approve pending", ApprovalPending, live, ApprovalApproved, nil},
		{"deny pending", ApprovalPending, live, ApprovalDenied, nil},
		{"empty status is pending", "", live, ApprovalApproved, nil},
		{"use approved", ApprovalApproved, live, ApprovalUsed, nil},
		{"no expiry never expires", ApprovalApproved, time.Time{}, ApprovalUsed, nil},
		{"use pending", ApprovalPending, live, ApprovalUsed, ErrApprovalTransition},
		{"re-decide approved", ApprovalApproved, live, ApprovalDenied, ErrApprovalTransition},
		{"denied is final", ApprovalDenied, live, ApprovalApproved, ErrApprovalTransition},
		{"used is final", ApprovalUsed, live, ApprovalApproved, ErrApprovalTransition},
		{"approve expired pending", ApprovalPending, past, ApprovalApproved, ErrApprovalExpired},
		{"use expired approval", ApprovalApproved, past, ApprovalUsed, ErrApprovalExpired},
		{"expires exactly at ExpiresAt", ApprovalPending, now, ApprovalApproved, ErrApprovalExpired},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := Approval{Status: tc.from, ExpiresAt: tc.expires}
			err := a.Transition(tc.to, now)
			if !errors.Is(err, tc.err) {
				t.Fatalf("Transition(%s -> %s) = %v, want %v", tc.from, tc.to, err, tc.err)
			}
			if err == nil && a.Status != tc.to {
				t.Fatalf("status = %s, want %s", a.Status, tc.to)
			}
			if err != nil && a.Status != tc.from {
				t.Fatalf("a refused transition changed the status to %s", a.Status)
			}
		})
	}
}

func TestApprovalStatusAt(t *testing.T) {
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	past := now.Add(-time.Minute)
	for st, want := range map[ApprovalStatus]ApprovalStatus{
		ApprovalPending: ApprovalExpired, ApprovalApproved: ApprovalExpired,
		ApprovalDenied: ApprovalDenied, ApprovalUsed: ApprovalUsed, "": ApprovalExpired,
	} {
		if got := (Approval{Status: st, ExpiresAt: past}).StatusAt(now); got != want {
			t.Errorf("StatusAt(%q past expiry) = %s, want %s", st, got, want)
		}
	}
}

func TestFeedbackTransitions(t *testing.T) {
	for _, tc := range []struct {
		from, to FeedbackStatus
		ok       bool
	}{
		{FeedbackPending, FeedbackAccepted, true},
		{FeedbackPending, FeedbackRejected, true},
		{"", FeedbackAccepted, true},
		{FeedbackAccepted, FeedbackRejected, false},
		{FeedbackRejected, FeedbackAccepted, false},
		{FeedbackAccepted, FeedbackAccepted, false},
		{FeedbackPending, FeedbackPending, false},
	} {
		c := FeedbackCase{Status: tc.from}
		err := c.Transition(tc.to)
		if (err == nil) != tc.ok || (err != nil && !errors.Is(err, ErrFeedbackTransition)) {
			t.Errorf("%q -> %s: err = %v, want ok=%v", tc.from, tc.to, err, tc.ok)
		}
		if err != nil && c.Status != tc.from {
			t.Errorf("%q -> %s: a refused transition changed the status", tc.from, tc.to)
		}
	}
}
