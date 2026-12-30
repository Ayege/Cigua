package app

import (
	"context"
	"slices"
	"strconv"

	"github.com/ayege/cigua/core/domain"
)

// Call order (ADR-0096): a policy says that a tool may be called only after a
// result of another tool in the same session. What counts is the guard's own
// record: it let the earlier call through, and a tool result answered that
// call by its id. The text of a result is never read here, so content that
// says "approved" meets no rule. Rego decides which rules a call falls under;
// this file keeps and reads the record.

// Namespaces of the guard's record, under domain.LabelGuard.
const (
	nsCalled   byte = 'c' // a call the guard let through
	nsResult   byte = 'r' // a result already counted, so it renews nothing
	nsAnswered byte = 'a' // the tool has answered in this session
)

func refValue(r domain.ToolRef, id string) string {
	return strconv.Quote(r.Server) + strconv.Quote(r.Tool) + strconv.Quote(id)
}

// prerequisites are the tools the policy's order rules wait for, each once.
func prerequisites(pol domain.AgentPolicy) []domain.ToolRef {
	var out []domain.ToolRef
	for _, r := range pol.CallOrder {
		if !slices.Contains(out, r.After) {
			out = append(out, r.After)
		}
	}
	return out
}

// ordered reports whether a call's session can hold a record: without an id,
// or without the claim its policy expects, one task's result would count for
// another.
func ordered(session string, src domain.SessionOrigin) bool {
	return session != "" && src != domain.SessionUnsigned
}

// RecordCalls keeps the calls that were let through and that an order rule of
// pol waits for. A call the store could not keep stays unrecorded, so what
// waits for it is held.
func (t *ProvenanceTracker) RecordCalls(ctx context.Context, pol domain.AgentPolicy, calls []domain.ToolCall) {
	if t == nil || t.Store == nil {
		return
	}
	refs := prerequisites(pol)
	for _, c := range calls {
		if c.Hosted || !ordered(c.Session, c.SessionSource) {
			continue
		}
		var vs []domain.ValueHash
		for _, r := range refs {
			if r.Names(c.Server, c.Tool) {
				vs = append(vs, t.hash(nsCalled, refValue(r, c.CallID)))
			}
		}
		t.recordGuard(ctx, domain.ProvenanceKey{Agent: c.Agent, Session: c.Session}, vs)
	}
}

// RecordResults keeps that tools the order rules of pol wait for answered:
// the results of in whose call the guard let through in this session. in names
// the caller and the session.
func (t *ProvenanceTracker) RecordResults(ctx context.Context, pol domain.AgentPolicy, in domain.ToolCall, results []domain.CallResult) {
	refs := prerequisites(pol)
	if t == nil || t.Store == nil || len(refs) == 0 || len(results) == 0 || !ordered(in.Session, in.SessionSource) {
		return
	}
	type claim struct {
		ref          domain.ToolRef
		called, seen domain.ValueHash
	}
	var claims []claim
	var probes []domain.ValueHash
	for _, res := range results {
		for _, r := range refs {
			// A result with neither id nor name answers nothing.
			if res.Tool != r.Tool && (res.Tool != "" || res.CallID == "") {
				continue
			}
			v := refValue(r, res.CallID)
			c := claim{r, t.hash(nsCalled, v), t.hash(nsResult, v)}
			claims, probes = append(claims, c), append(probes, c.called, c.seen)
		}
	}
	if len(claims) == 0 {
		return
	}
	key := domain.ProvenanceKey{Agent: in.Agent, Session: in.Session}
	view, err := t.Store.Lookup(ctx, key, probes, t.Clock.Now())
	if err != nil {
		t.failed("lookup")
		return
	}
	has := func(h domain.ValueHash) bool { return view.Labels[h]&domain.LabelGuard != 0 }
	var vs []domain.ValueHash
	for _, c := range claims {
		if has(c.called) && !has(c.seen) {
			vs = append(vs, c.seen, t.hash(nsAnswered, refValue(c.ref, "")))
		}
	}
	t.recordGuard(ctx, key, vs)
}

func (t *ProvenanceTracker) recordGuard(ctx context.Context, key domain.ProvenanceKey, vs []domain.ValueHash) {
	if len(vs) == 0 {
		return
	}
	if err := t.Store.Record(ctx, key, domain.ProvenanceRecord{Label: domain.LabelGuard, Values: vs}, t.Clock.Now(), t.ttl()); err != nil {
		t.failed("record")
	}
}

// orderProbes are the hashes that say which prerequisites of a call's policy
// have answered, one per entry of refs.
func (t *ProvenanceTracker) orderProbes(pol domain.AgentPolicy, call domain.ToolCall) (refs []domain.ToolRef, hashes []domain.ValueHash) {
	if !ordered(call.Session, call.SessionSource) {
		return nil, nil
	}
	refs = prerequisites(pol)
	for _, r := range refs {
		hashes = append(hashes, t.hash(nsAnswered, refValue(r, "")))
	}
	return refs, hashes
}

// answered are the refs whose hash the session's own view holds.
func answered(refs []domain.ToolRef, hashes []domain.ValueHash, own domain.ProvenanceView) []domain.ToolRef {
	var out []domain.ToolRef
	for i, r := range refs {
		if own.Labels[hashes[i]]&domain.LabelGuard != 0 {
			out = append(out, r)
		}
	}
	return out
}
