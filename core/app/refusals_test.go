package app

import (
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
	"github.com/ayege/cigua/core/ports/fakes"
)

// Every refusal a use case returns is of a kind, so an adapter maps the
// kind once, and the specific error stays testable with errors.Is (B314).
func TestRefusalKinds(t *testing.T) {
	q := &Quarantines{Clock: fakes.Clock{T: t0}}
	g := &GrantLedger{Clock: fakes.Clock{T: t0}, IDs: &fakes.IDGen{}}
	selfGrant := g.Validate(domain.Grant{Agent: "spiffe://a/bot", Tools: []domain.ToolRule{{Tool: "x"}}, TTL: time.Hour}, "spiffe://a/bot")
	if selfGrant != ErrSelfGrant {
		t.Fatalf("Validate = %v, want ErrSelfGrant itself", selfGrant)
	}
	for _, tc := range []struct {
		err  error
		kind error
	}{
		{ErrReasonRequired, domain.ErrInvalid},
		{fmt.Errorf("deny: %w", ErrReasonRequired), domain.ErrInvalid},
		{ErrGrantInvalid, domain.ErrInvalid},
		{ErrQuarantineInvalid, domain.ErrInvalid},
		{ErrAlert, domain.ErrInvalid},
		{ErrQuery, domain.ErrInvalid},
		{ErrPlanEmpty, domain.ErrInvalid},
		{ErrApproverRequired, domain.ErrForbidden},
		{ErrSelfApproval, domain.ErrForbidden},
		{selfGrant, domain.ErrForbidden},
		{q.Validate(domain.Quarantine{Agent: "spiffe://a/bot", By: "spiffe://a/bot"}), domain.ErrForbidden},
		{ErrSelfReview, domain.ErrForbidden},
		{fmt.Errorf("%w: id-9", ErrApprovalNotFound), domain.ErrNotFound},
		{ErrNoRuntimeQuarantine, domain.ErrNotFound},
		{ErrFeedbackNotFound, domain.ErrNotFound},
		{ErrSuppressionNotFound, domain.ErrNotFound},
		{ErrApprovalNotPending, domain.ErrConflict},
		{ErrPlanExists, domain.ErrConflict},
		{ports.ErrConflict, domain.ErrConflict},
		{ErrApprovalExpired, domain.ErrExpired},
		{errStoreDown, nil},
		{ErrPlansFull, nil}, // a store failure: retry
		{ErrPlanLimit, nil}, // the Scan API answers 429
	} {
		if got := domain.ErrorKind(tc.err); got != tc.kind {
			t.Errorf("%v is of kind %v, want %v", tc.err, got, tc.kind)
		}
	}
	if !errors.Is(fmt.Errorf("deny: %w", ErrReasonRequired), ErrReasonRequired) {
		t.Fatal("a wrapped refusal must still match its own error")
	}
}
