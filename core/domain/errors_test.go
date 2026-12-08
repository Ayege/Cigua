package domain

import (
	"errors"
	"fmt"
	"testing"
)

// A refusal keeps its own text, is of its kind, and stays both when wrapped
// (B314).
func TestErrorKinds(t *testing.T) {
	cause := errors.New("cause")
	for _, tc := range []struct {
		err  error
		kind error
		text string
	}{
		{Refusal(ErrNotFound, "no such case"), ErrNotFound, "no such case"},
		{Refusal(ErrInvalid, "content is %d bytes", 9), ErrInvalid, "content is 9 bytes"},
		{fmt.Errorf("reject: %w", Refusal(ErrForbidden, "not yours")), ErrForbidden, "reject: not yours"},
		{Refusal(ErrConflict, "lost: %w", cause), ErrConflict, "lost: cause"},
		{ErrApprovalTransition, ErrConflict, "invalid approval transition"},
		{ErrFeedbackTransition, ErrConflict, "invalid feedback transition"},
		{ErrApprovalExpired, ErrExpired, "approval has expired"},
		{cause, nil, "cause"},
		{nil, nil, ""},
	} {
		if got := ErrorKind(tc.err); got != tc.kind {
			t.Errorf("ErrorKind(%v) = %v, want %v", tc.err, got, tc.kind)
		}
		if tc.err != nil && tc.err.Error() != tc.text {
			t.Errorf("text %q, want %q", tc.err.Error(), tc.text)
		}
	}
	if err := Refusal(ErrConflict, "lost: %w", cause); !errors.Is(err, cause) {
		t.Fatal("a refusal must keep the error it wraps")
	}
}
