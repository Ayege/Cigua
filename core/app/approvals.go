package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"time"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

// ErrApprovalNotPending is returned when deciding a non-pending approval.
var ErrApprovalNotPending = domain.Refusal(domain.ErrConflict, "approval is not pending")

// ErrApprovalNotFound is returned for an unknown id and for an approval of
// an agent outside the caller's scope, so a scoped caller cannot probe ids.
var ErrApprovalNotFound = domain.Refusal(domain.ErrNotFound, "approval not found")

// ErrApprovalExpired is returned when deciding an approval past its expiry.
var ErrApprovalExpired = domain.ErrApprovalExpired

// Refusals of an approver: it has no identity, or it is the agent itself.
var (
	ErrApproverRequired = domain.Refusal(domain.ErrForbidden, "approver identity is required")
	ErrSelfApproval     = domain.Refusal(domain.ErrForbidden, "an agent cannot approve its own action")
)

// ErrReasonRequired refuses a denial or a feedback rejection without a
// reason: the audit record must say why. Every surface gets it from the use
// case.
var ErrReasonRequired = domain.Refusal(domain.ErrInvalid, "a reason is required")

// ErrApprovalLimit is returned when an agent already has MaxPending
// approvals waiting for a decision.
var ErrApprovalLimit = errors.New("too many pending approvals")

// ErrApprovalDenied is returned by Request when a human denied this exact
// call (same CallHash) within TTL of the denial: the denial stands, and no
// new approval is requested, so retrying a denied call cannot wear the
// approver down.
var ErrApprovalDenied = errors.New("a human denied this call")

const (
	defaultApprovalRetention = 24 * time.Hour
	defaultMaxPending        = 100
	// approvalSweepEvery bounds how often finished approvals are removed.
	approvalSweepEvery = time.Minute
)

// ApproveToolCalls implements human-in-the-loop approval for tool calls that
// an AgentPolicy marks require_approval. An approval authorizes exactly one
// identical call (same agent, server, tool and arguments) before it expires.
type ApproveToolCalls struct {
	Store ports.ApprovalStore
	Clock ports.Clock
	IDs   ports.IDGen
	TTL   time.Duration // default 1h
	// Retention is how long a denied, used or expired approval is kept
	// before it is removed (default 24h, never less than TTL, so a denial
	// stands its full TTL). The decision log keeps the history.
	Retention time.Duration
	// MaxPending caps the approvals of one agent that wait for a decision
	// (default 100); a request beyond it fails with ErrApprovalLimit. The
	// store checks it as it creates the approval, so racing requests do
	// not exceed it.
	MaxPending int
	// Decisions records requests, decisions and uses (ADR-0029). Optional.
	Decisions *DecisionLog
	// OnStoreError, if set, is told of every failed store operation that
	// DecideToolCall turned into a reason ("consume" or "request"). For
	// metrics.
	OnStoreError func(op string)
	// OnRequested, if set, is told of every approval requested (a request
	// that finds the call's pending approval asks nothing new), and
	// OnDecided of every decision a human made, with the time the approval
	// waited for it. For metrics.
	OnRequested func()
	OnDecided   func(approved bool, waited time.Duration)
	// OnExpired, if set, is told of every approval that expired without a
	// decision, once across replicas.
	OnExpired func()

	nextSweep atomic.Int64 // unix nanoseconds
}

func (uc *ApproveToolCalls) ttl() time.Duration {
	if uc.TTL <= 0 {
		return time.Hour
	}
	return uc.TTL
}

func (uc *ApproveToolCalls) storeError(op string) {
	if uc != nil && uc.OnStoreError != nil {
		uc.OnStoreError(op)
	}
}

// query filters in the store when it can; otherwise it filters a full
// listing here.
func (uc *ApproveToolCalls) query(ctx context.Context, q domain.ApprovalQuery) ([]domain.Approval, error) {
	if s, ok := uc.Store.(ports.ApprovalSelector); ok {
		return s.Select(ctx, q)
	}
	all, err := uc.Store.List(ctx, "")
	if err != nil {
		return nil, err
	}
	out := all[:0:0]
	for _, a := range all {
		if q.Matches(a) {
			out = append(out, a)
		}
	}
	return out, nil
}

// sweep, at most once per approvalSweepEvery and with a store that prunes
// (both guard stores do), notes the approvals that expired without a
// decision and removes the approvals finished for Retention. Best effort: a
// failed sweep is retried by the next. A denial is kept for at least the
// TTL: Request needs it to refuse a retry of the denied call
// (ErrApprovalDenied).
func (uc *ApproveToolCalls) sweep(ctx context.Context, now time.Time) {
	p, ok := uc.Store.(ports.ApprovalPruner)
	if !ok {
		return
	}
	next := uc.nextSweep.Load()
	if now.UnixNano() < next || !uc.nextSweep.CompareAndSwap(next, now.Add(approvalSweepEvery).UnixNano()) {
		return
	}
	uc.noteExpired(ctx, now)
	keep := uc.Retention
	if keep <= 0 {
		keep = defaultApprovalRetention
	}
	keep = max(keep, uc.ttl())
	_, _ = p.Prune(ctx, func(a domain.Approval) bool {
		at, done := a.FinishedAt(now)
		return done && !now.Before(at.Add(keep))
	})
}

// noteExpired stores the expiry of each approval that expired while pending
// and tells OnExpired of it. The update is a compare-and-swap, so of the
// replicas that find it one notes it; one that lost the race, or failed, is
// left to them or to the next sweep.
func (uc *ApproveToolCalls) noteExpired(ctx context.Context, now time.Time) {
	as, err := uc.query(ctx, domain.ApprovalQuery{Status: domain.ApprovalExpired, Now: now})
	if err != nil {
		return
	}
	for _, a := range as {
		if a.Expire(now) && uc.Store.Update(ctx, a) == nil && uc.OnExpired != nil {
			uc.OnExpired()
		}
	}
}

// CallHash identifies a call independent of map ordering. A call made in a
// session is bound to it, so an approval (or a denial) in one task never
// covers the same call in another. Without a session the hash is what it
// was before sessions were bound, so stored approvals stay valid.
func CallHash(c domain.ToolCall) string {
	// encoding/json sorts map keys and writes a json.Number's digits as they
	// came, so integers above 2^53 do not collide. No raw NUL in JSON.
	args, err := json.Marshal(c.Arguments)
	if err != nil {
		// Not encodable (a NaN from an in-process caller): hash the Go value,
		// so such calls never share the hash of empty arguments.
		args = fmt.Appendf(nil, "\x01%#v", c.Arguments)
	}
	s := c.Agent + "\x00" + c.Server + "\x00" + c.Tool + "\x00" + string(args)
	if c.Session != "" {
		s += "\x00session\x00" + c.Session
	}
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// Consume returns true (and marks the approval used) if an approved, unused,
// unexpired approval exists for this exact call.
func (uc *ApproveToolCalls) Consume(ctx context.Context, c domain.ToolCall) (bool, string, error) {
	ok, id, err := uc.consume(ctx, c)
	if ok {
		e := callEvent(domain.KindApprovalUsed, c, domain.ActionAllow)
		e.ApprovalID = id
		uc.Decisions.Record(ctx, e)
	}
	return ok, id, err
}

// approvalAttempts bounds the re-reads after a lost compare-and-swap.
const approvalAttempts = 4

// consume re-reads and re-applies the transition when the store reports a
// conflict, so of several identical calls exactly one uses the approval.
func (uc *ApproveToolCalls) consume(ctx context.Context, c domain.ToolCall) (ok bool, id string, err error) {
	hash := CallHash(c)
	for i := 0; i < approvalAttempts; i++ {
		if ok, id, err = uc.consumeOnce(ctx, hash); !errors.Is(err, ports.ErrConflict) {
			break
		}
	}
	return ok, id, err
}

func (uc *ApproveToolCalls) consumeOnce(ctx context.Context, hash string) (bool, string, error) {
	as, err := uc.Store.FindByHash(ctx, hash)
	if err != nil {
		return false, "", err
	}
	now := uc.Clock.Now()
	for _, a := range as {
		if a.StatusAt(now) != domain.ApprovalApproved {
			continue
		}
		if err := a.Transition(domain.ApprovalUsed, now); err != nil {
			return false, "", err
		}
		if err := uc.Store.Update(ctx, a); err != nil {
			return false, "", err
		}
		return true, a.ID, nil
	}
	return false, "", nil
}

// Request creates (or returns the existing pending) approval for a call.
func (uc *ApproveToolCalls) Request(ctx context.Context, c domain.ToolCall, reason string, held ...*domain.HoldDetail) (domain.Approval, error) {
	var why *domain.HoldDetail
	if len(held) > 0 {
		why = held[0]
	}
	a, created, err := uc.request(ctx, c, reason, why)
	if err == nil && created {
		e := callEvent(domain.KindApprovalRequested, c, domain.ActionRequireApproval)
		e.ApprovalID, e.Reasons = a.ID, []string{reason}
		uc.Decisions.Record(ctx, e)
		if uc.OnRequested != nil {
			uc.OnRequested()
		}
	}
	return a, err
}

func (uc *ApproveToolCalls) request(ctx context.Context, c domain.ToolCall, reason string, held *domain.HoldDetail) (domain.Approval, bool, error) {
	hash := CallHash(c)
	as, err := uc.Store.FindByHash(ctx, hash)
	if err != nil {
		return domain.Approval{}, false, err
	}
	now := uc.Clock.Now()
	for _, a := range as {
		switch st := a.StatusAt(now); {
		case st == domain.ApprovalPending:
			return a, false, nil
		case st == domain.ApprovalDenied && now.Before(a.Decided.Add(uc.ttl())):
			return a, false, ErrApprovalDenied
		}
	}
	uc.sweep(ctx, now)
	limit := uc.MaxPending
	if limit <= 0 {
		limit = defaultMaxPending
	}
	a := domain.Approval{ID: uc.IDs.NewID(), CallHash: hash, Agent: c.Agent, Server: c.Server, Tool: c.Tool, Session: c.Session,
		Arguments: c.Arguments, Status: domain.ApprovalPending, Reason: reason, Created: now, ExpiresAt: now.Add(uc.ttl()), Held: held}
	got, err := uc.Store.Create(ctx, a, now, limit)
	switch {
	case errors.Is(err, ports.ErrExists): // an identical call created it first
		return got, false, nil
	case errors.Is(err, ports.ErrLimit):
		return domain.Approval{}, false, fmt.Errorf("%w: agent %s has %d (the limit)", ErrApprovalLimit, c.Agent, limit)
	case err != nil:
		return domain.Approval{}, false, err
	}
	return got, true, nil
}

// DecideOption adds to the record of a decision.
type DecideOption func(*domain.Approval)

// PersonName is the form in which the name of a person is recorded: trimmed,
// with no control characters, and capped like every other audit field.
func PersonName(s string) string { return domain.CapField(strings.TrimSpace(s)) }

// OnBehalfOf records the person who made a decision through the approver's
// key, such as the console's signed-in user. It is the caller's word: every
// check stays on the approver. "" names nobody.
func OnBehalfOf(person string) DecideOption {
	person = PersonName(person)
	return func(a *domain.Approval) { a.DecidedBy = person }
}

// Decide approves or denies a pending approval of any agent.
func (uc *ApproveToolCalls) Decide(ctx context.Context, id string, approve bool, approver, reason string, opts ...DecideOption) (domain.Approval, error) {
	return uc.DecideWithin(ctx, "", id, approve, approver, reason, opts...)
}

// DecideWithin is Decide for a caller bound to the identity pattern scope
// ("" for any agent): an approval of another agent is not found.
func (uc *ApproveToolCalls) DecideWithin(ctx context.Context, scope, id string, approve bool, approver, reason string, opts ...DecideOption) (domain.Approval, error) {
	a, err := uc.decide(ctx, scope, id, approve, approver, reason, opts)
	if err == nil {
		action := domain.ActionBlock
		if approve {
			action = domain.ActionAllow
		}
		e := callEvent(domain.KindApprovalDecided, domain.ToolCall{Agent: a.Agent, Server: a.Server, Tool: a.Tool, Arguments: a.Arguments, Session: a.Session}, action)
		e.ApprovalID, e.Actor, e.DecidedBy = a.ID, approver, a.DecidedBy
		if a.Reason != "" {
			e.Reasons = []string{a.Reason}
		}
		uc.Decisions.Record(ctx, e)
		if uc.OnDecided != nil && !a.Created.IsZero() {
			uc.OnDecided(approve, max(a.Decided.Sub(a.Created), 0))
		}
	}
	return a, err
}

// decide re-reads after a conflict: a concurrent decision makes the retry
// fail with ErrApprovalNotPending, so one approval has one decision.
func (uc *ApproveToolCalls) decide(ctx context.Context, scope, id string, approve bool, approver, reason string, opts []DecideOption) (a domain.Approval, err error) {
	for i := 0; i < approvalAttempts; i++ {
		if a, err = uc.decideOnce(ctx, scope, id, approve, approver, reason, opts); !errors.Is(err, ports.ErrConflict) {
			break
		}
	}
	return a, err
}

func (uc *ApproveToolCalls) decideOnce(ctx context.Context, scope, id string, approve bool, approver, reason string, opts []DecideOption) (domain.Approval, error) {
	a, now, err := uc.decidable(ctx, scope, id, approve, approver, reason)
	if err != nil {
		return a, err
	}
	to := domain.ApprovalDenied
	if approve {
		to = domain.ApprovalApproved
	}
	if err := a.Transition(to, now); err != nil {
		return a, err
	}
	a.Approver, a.Decided = approver, now
	for _, o := range opts {
		o(&a)
	}
	// A named person's reason is theirs even when blank: the reason the call
	// was held for must not read as their own.
	if reason != "" || a.DecidedBy != "" {
		a.Reason = reason
	}
	return a, uc.Store.Update(ctx, a)
}

// Decidable returns the approval when approver may make this decision now,
// and the error DecideWithin would return otherwise. Nothing is stored, so a
// caller can refuse a decision before it records one.
func (uc *ApproveToolCalls) Decidable(ctx context.Context, scope, id string, approve bool, approver, reason string) (domain.Approval, error) {
	a, _, err := uc.decidable(ctx, scope, id, approve, approver, reason)
	return a, err
}

// decidable also returns the time the state was read at. An error that is
// none of the package's approval errors is a store failure.
func (uc *ApproveToolCalls) decidable(ctx context.Context, scope, id string, approve bool, approver, reason string) (domain.Approval, time.Time, error) {
	now := uc.Clock.Now()
	a, ok, err := uc.Store.Get(ctx, id)
	if err != nil {
		return domain.Approval{}, now, err
	}
	if !ok || !domain.InScope(scope, a.Agent) {
		return domain.Approval{}, now, fmt.Errorf("%w: %s", ErrApprovalNotFound, id)
	}
	switch a.StatusAt(now) {
	case domain.ApprovalPending:
	case domain.ApprovalExpired:
		return a, now, ErrApprovalExpired
	default:
		return a, now, ErrApprovalNotPending
	}
	if approver == "" {
		return a, now, ErrApproverRequired
	}
	if approver == a.Agent {
		return a, now, ErrSelfApproval
	}
	if !approve && strings.TrimSpace(reason) == "" {
		return a, now, fmt.Errorf("deny: %w", ErrReasonRequired)
	}
	return a, now, nil
}

// Get returns one approval, with its state at now, when the identity
// pattern scope ("" for any agent) matches its agent; otherwise
// ErrApprovalNotFound, so a scoped caller cannot probe ids.
func (uc *ApproveToolCalls) Get(ctx context.Context, scope, id string) (domain.Approval, error) {
	a, ok, err := uc.Store.Get(ctx, id)
	if err != nil {
		return domain.Approval{}, err
	}
	if !ok || !domain.InScope(scope, a.Agent) {
		return domain.Approval{}, fmt.Errorf("%w: %s", ErrApprovalNotFound, id)
	}
	a.Status = a.StatusAt(uc.Clock.Now())
	return a, nil
}

// List returns the approvals in state st ("" for all) of the agents the
// identity pattern scope matches ("" for all), oldest first, each with its
// state at now: a pending or approved approval past its expiry is listed as
// expired, so it never shows as waiting for a decision.
func (uc *ApproveToolCalls) List(ctx context.Context, st domain.ApprovalStatus, scope string) ([]domain.Approval, error) {
	now := uc.Clock.Now()
	uc.sweep(ctx, now)
	out, err := uc.query(ctx, domain.ApprovalQuery{Status: st, Scope: scope, Now: now})
	if err != nil {
		return nil, err
	}
	for i := range out {
		out[i].Status = out[i].StatusAt(now)
	}
	return out, nil
}
