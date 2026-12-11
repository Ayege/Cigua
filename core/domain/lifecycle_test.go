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

func TestApprovalFinishedAt(t *testing.T) {
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	created, decided := now.Add(-3*time.Hour), now.Add(-2*time.Hour)
	live, past := now.Add(time.Hour), now.Add(-time.Hour)
	for _, tc := range []struct {
		name string
		a    Approval
		at   time.Time
		done bool
	}{
		{"pending", Approval{Status: ApprovalPending, ExpiresAt: live}, time.Time{}, false},
		{"approved", Approval{Status: ApprovalApproved, Decided: decided, ExpiresAt: live}, time.Time{}, false},
		{"denied", Approval{Status: ApprovalDenied, Decided: decided, ExpiresAt: live}, decided, true},
		{"used", Approval{Status: ApprovalUsed, Decided: decided, ExpiresAt: past}, decided, true},
		{"used without a decision time", Approval{Status: ApprovalUsed, Created: created}, created, true},
		{"expired pending", Approval{Status: ApprovalPending, ExpiresAt: past}, past, true},
		{"expired approved", Approval{Status: ApprovalApproved, Decided: decided, ExpiresAt: past}, past, true},
	} {
		if at, done := tc.a.FinishedAt(now); done != tc.done || !at.Equal(tc.at) {
			t.Errorf("%s: FinishedAt = %v %v, want %v %v", tc.name, at, done, tc.at, tc.done)
		}
	}
}

func TestApprovalQueryMatches(t *testing.T) {
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	waiting := Approval{Agent: "spiffe://a/bot", Status: ApprovalPending, ExpiresAt: now.Add(time.Hour)}
	stale := Approval{Agent: "spiffe://a/bot", Status: ApprovalPending, ExpiresAt: now.Add(-time.Hour)}
	for _, tc := range []struct {
		name string
		q    ApprovalQuery
		a    Approval
		want bool
	}{
		{"no filter", ApprovalQuery{Now: now}, stale, true},
		{"state", ApprovalQuery{Status: ApprovalPending, Now: now}, waiting, true},
		{"a pending approval past its expiry is not pending", ApprovalQuery{Status: ApprovalPending, Now: now}, stale, false},
		{"expired is a state at Now", ApprovalQuery{Status: ApprovalExpired, Now: now}, stale, true},
		{"agent", ApprovalQuery{Agent: "spiffe://a/bot", Now: now}, waiting, true},
		{"another agent", ApprovalQuery{Agent: "spiffe://a/other", Now: now}, waiting, false},
		{"the agent is exact, not a pattern", ApprovalQuery{Agent: "spiffe://a/*", Now: now}, waiting, false},
		{"agent and state", ApprovalQuery{Agent: "spiffe://a/bot", Status: ApprovalPending, Now: now}, stale, false},
		{"inside the scope", ApprovalQuery{Scope: "spiffe://a/*", Now: now}, waiting, true},
		{"outside the scope", ApprovalQuery{Scope: "spiffe://b/*", Now: now}, waiting, false},
		{"the agent, outside the scope", ApprovalQuery{Agent: "spiffe://a/bot", Scope: "spiffe://b/*", Now: now}, waiting, false},
	} {
		if got := tc.q.Matches(tc.a); got != tc.want {
			t.Errorf("%s: Matches = %v, want %v", tc.name, got, tc.want)
		}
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

// B455: only an approval still pending at its expiry is stored as expired,
// once; it then stays expired and finished at its expiry.
func TestApprovalExpire(t *testing.T) {
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	live, past := now.Add(time.Hour), now.Add(-time.Hour)
	for name, tc := range map[string]struct {
		a  Approval
		ok bool
	}{
		"expired pending":  {Approval{Status: ApprovalPending, ExpiresAt: past}, true},
		"expired unset":    {Approval{ExpiresAt: past}, true},
		"live pending":     {Approval{Status: ApprovalPending, ExpiresAt: live}, false},
		"expired approved": {Approval{Status: ApprovalApproved, ExpiresAt: past}, false},
		"denied":           {Approval{Status: ApprovalDenied, ExpiresAt: past}, false},
		"already noted":    {Approval{Status: ApprovalExpired, ExpiresAt: past}, false},
	} {
		before := tc.a.Status
		if ok := tc.a.Expire(now); ok != tc.ok {
			t.Errorf("%s: Expire = %v, want %v", name, ok, tc.ok)
		}
		if !tc.ok && tc.a.Status != before {
			t.Errorf("%s: Expire changed the status to %s", name, tc.a.Status)
		}
		if tc.ok {
			if at, done := tc.a.FinishedAt(now); tc.a.Status != ApprovalExpired || tc.a.StatusAt(now) != ApprovalExpired || !done || !at.Equal(past) {
				t.Errorf("%s: noted as %s, finished %v at %v", name, tc.a.Status, done, at)
			}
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
