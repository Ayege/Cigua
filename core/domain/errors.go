package domain

import (
	"errors"
	"fmt"
)

// Error kinds say why a request was refused, so an adapter maps each kind
// once (an HTTP status, an exit code) instead of every error (B314). A
// specific error wraps its kind: errors.Is(err, ErrNotFound) holds for
// every not-found error, and errors.Is on the specific error still works.
// An error of no kind is a failure, such as a store that did not answer.
var (
	// ErrInvalid: the request is malformed or incomplete.
	ErrInvalid = errors.New("invalid")
	// ErrForbidden: the caller may not make it, such as an agent or a
	// person acting on itself (approving its own call, granting or
	// quarantining itself, reviewing its own report).
	ErrForbidden = errors.New("forbidden")
	// ErrNotFound: no such record, or one outside the caller's scope.
	ErrNotFound = errors.New("not found")
	// ErrConflict: the record's state refuses the change, or another writer
	// changed it first.
	ErrConflict = errors.New("conflict")
	// ErrExpired: the record expired before the change.
	ErrExpired = errors.New("expired")
)

// errorKinds lists the kinds in the order ErrorKind tries them.
var errorKinds = []error{ErrInvalid, ErrForbidden, ErrNotFound, ErrConflict, ErrExpired}

// Refusal returns an error of kind whose text is fmt.Errorf(format,
// args...): the kind is not part of the message. A %w verb wraps as
// fmt.Errorf does.
func Refusal(kind error, format string, args ...any) error {
	return &refusal{kind: kind, err: fmt.Errorf(format, args...)}
}

type refusal struct{ kind, err error }

func (r *refusal) Error() string   { return r.err.Error() }
func (r *refusal) Unwrap() []error { return []error{r.err, r.kind} }

// ErrorKind returns the kind of err (one of the Err kinds above), or nil
// when err has none.
func ErrorKind(err error) error {
	for _, k := range errorKinds {
		if errors.Is(err, k) {
			return k
		}
	}
	return nil
}
