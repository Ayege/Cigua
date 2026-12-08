package ports

import (
	"errors"
	"testing"
	"time"

	"github.com/ayege/cigua/core/domain"
)

// AdmitApproval is the one rule every approval store applies on Create
// (B88).
func TestAdmitApproval(t *testing.T) {
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	req := func(id, hash string) domain.Approval {
		return domain.Approval{ID: id, CallHash: hash, Status: domain.ApprovalPending, ExpiresAt: now.Add(time.Hour)}
	}
	mine := req("mine", "h")
	expired, denied, used := req("expired", "h"), req("denied", "h"), mine
	expired.ExpiresAt, denied.Status, used.Status = now, domain.ApprovalDenied, domain.ApprovalUsed
	for _, tc := range []struct {
		name     string
		a        domain.Approval
		perAgent int
		listed   []domain.Approval
		err      error
		got      string
	}{
		{"nothing pending", mine, 1, nil, nil, "mine"},
		{"an older pending approval of the call", mine, 0, []domain.Approval{req("older", "h")}, ErrExists, "older"},
		{"read back after an older one", mine, 0, []domain.Approval{req("older", "h"), mine}, ErrExists, "older"},
		{"read back before a newer one", mine, 1, []domain.Approval{mine, req("newer", "h")}, nil, "mine"},
		{"finished approvals of the call", mine, 1, []domain.Approval{expired, denied}, nil, "mine"},
		{"at the cap", mine, 2, []domain.Approval{req("x", "h1"), req("y", "h2")}, ErrLimit, "mine"},
		{"the cap counts calls", mine, 2, []domain.Approval{req("x", "h1"), req("y", "h1")}, nil, "mine"},
		{"no cap", mine, 0, []domain.Approval{req("x", "h1"), req("y", "h2")}, nil, "mine"},
		{"a record, not a request", used, 1, []domain.Approval{req("x", "h1"), req("older", "h")}, nil, "mine"},
	} {
		got, err := AdmitApproval(tc.a, now, tc.perAgent, tc.listed)
		if !errors.Is(err, tc.err) || got.ID != tc.got {
			t.Errorf("%s: got %s, %v; want %s, %v", tc.name, got.ID, err, tc.got, tc.err)
		}
	}
}
