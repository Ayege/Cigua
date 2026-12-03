package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

// ErrApprovalNotPending is returned when deciding a non-pending approval.
var ErrApprovalNotPending = errors.New("approval is not pending")

// ErrApprovalExpired is returned when deciding an approval past its expiry.
var ErrApprovalExpired = domain.ErrApprovalExpired

// ApproveToolCalls implements human-in-the-loop approval for tool calls that
// an AgentPolicy marks require_approval. An approval authorizes exactly one
// identical call (same agent, server, tool and arguments) before it expires.
type ApproveToolCalls struct {
	Store ports.ApprovalStore
	Clock ports.Clock
	IDs   ports.IDGen
	TTL   time.Duration // default 1h
	// Decisions records requests, decisions and uses (ADR-0029). Optional.
	Decisions *DecisionLog
}

// CallHash identifies a call independent of map ordering.
func CallHash(c domain.ToolCall) string {
	args, _ := json.Marshal(c.Arguments) // encoding/json sorts map keys
	h := sha256.Sum256([]byte(c.Agent + "\x00" + c.Server + "\x00" + c.Tool + "\x00" + string(args)))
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

func (uc *ApproveToolCalls) consume(ctx context.Context, c domain.ToolCall) (bool, string, error) {
	as, err := uc.Store.FindByHash(ctx, CallHash(c))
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
func (uc *ApproveToolCalls) Request(ctx context.Context, c domain.ToolCall, reason string) (domain.Approval, error) {
	a, created, err := uc.request(ctx, c, reason)
	if err == nil && created {
		e := callEvent(domain.KindApprovalRequested, c, domain.ActionRequireApproval)
		e.ApprovalID, e.Reasons = a.ID, []string{reason}
		uc.Decisions.Record(ctx, e)
	}
	return a, err
}

func (uc *ApproveToolCalls) request(ctx context.Context, c domain.ToolCall, reason string) (domain.Approval, bool, error) {
	hash := CallHash(c)
	as, err := uc.Store.FindByHash(ctx, hash)
	if err != nil {
		return domain.Approval{}, false, err
	}
	now := uc.Clock.Now()
	for _, a := range as {
		if a.StatusAt(now) == domain.ApprovalPending {
			return a, false, nil
		}
	}
	ttl := uc.TTL
	if ttl <= 0 {
		ttl = time.Hour
	}
	a := domain.Approval{ID: uc.IDs.NewID(), CallHash: hash, Agent: c.Agent, Server: c.Server, Tool: c.Tool,
		Arguments: c.Arguments, Status: domain.ApprovalPending, Reason: reason, Created: now, ExpiresAt: now.Add(ttl)}
	return a, true, uc.Store.Create(ctx, a)
}

// Decide approves or denies a pending approval.
func (uc *ApproveToolCalls) Decide(ctx context.Context, id string, approve bool, approver, reason string) (domain.Approval, error) {
	a, err := uc.decide(ctx, id, approve, approver, reason)
	if err == nil {
		action := domain.ActionBlock
		if approve {
			action = domain.ActionAllow
		}
		e := callEvent(domain.KindApprovalDecided, domain.ToolCall{Agent: a.Agent, Server: a.Server, Tool: a.Tool, Arguments: a.Arguments}, action)
		e.ApprovalID, e.Actor, e.Reasons = a.ID, approver, []string{a.Reason}
		uc.Decisions.Record(ctx, e)
	}
	return a, err
}

func (uc *ApproveToolCalls) decide(ctx context.Context, id string, approve bool, approver, reason string) (domain.Approval, error) {
	a, ok, err := uc.Store.Get(ctx, id)
	if err != nil {
		return a, err
	}
	if !ok {
		return a, fmt.Errorf("approval %s not found", id)
	}
	now := uc.Clock.Now()
	switch a.StatusAt(now) {
	case domain.ApprovalPending:
	case domain.ApprovalExpired:
		return a, ErrApprovalExpired
	default:
		return a, ErrApprovalNotPending
	}
	if approver == "" {
		return a, errors.New("approver identity is required")
	}
	if approver == a.Agent {
		return a, errors.New("an agent cannot approve its own action")
	}
	to := domain.ApprovalDenied
	if approve {
		to = domain.ApprovalApproved
	}
	if err := a.Transition(to, now); err != nil {
		return a, err
	}
	a.Approver, a.Decided = approver, now
	if reason != "" {
		a.Reason = reason
	}
	return a, uc.Store.Update(ctx, a)
}

// List returns the approvals in state st ("" for all), oldest first, each
// with its state at now: a pending or approved approval past its expiry is
// listed as expired, so it never shows as waiting for a decision.
func (uc *ApproveToolCalls) List(ctx context.Context, st domain.ApprovalStatus) ([]domain.Approval, error) {
	all, err := uc.Store.List(ctx, "")
	if err != nil {
		return nil, err
	}
	now := uc.Clock.Now()
	out := all[:0:0]
	for _, a := range all {
		a.Status = a.StatusAt(now)
		if st == "" || a.Status == st {
			out = append(out, a)
		}
	}
	return out, nil
}
