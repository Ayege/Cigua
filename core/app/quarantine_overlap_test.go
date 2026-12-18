package app

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports/fakes"
)

// B560: two quarantines may name one agent (an AgentQuarantine made by hand
// beside a runtime or a playbook one, or two resources). The end of one is
// recorded as that, and agent.release (and the "released" decision) only when
// no live entry is left, so a SIEM rule that takes the agent as free on a
// release is right.

const overlapAgent = "spiffe://a/b"

type overlap struct {
	clk   *fakes.Clock
	sink  *decisionSink
	audit *fakes.Auditor
	q     *Quarantines
	crd   []domain.Quarantine
}

func newOverlap(store *sharedQuarantines) *overlap {
	o := &overlap{clk: &fakes.Clock{T: t0}, sink: &decisionSink{}, audit: &fakes.Auditor{}}
	o.q = &Quarantines{Clock: o.clk, Audit: o.audit, Decisions: &DecisionLog{Publisher: o.sink, Clock: o.clk, IDs: &fakes.IDGen{}}}
	if store != nil {
		o.q.Store = store
	}
	o.q.SetSource(func() []domain.Quarantine { return slices.Clone(o.crd) })
	return o
}

func hand(by string, until time.Time) domain.Quarantine {
	return domain.Quarantine{Agent: overlapAgent, By: by, Source: "crd", Until: until}
}

func (o *overlap) kinds(k domain.DecisionKind) (n int) {
	for _, e := range o.sink.events {
		if e.Kind == k && e.Agent == overlapAgent {
			n++
		}
	}
	return n
}

func (o *overlap) audited(action string) (out []domain.AuditRecord) {
	for _, r := range o.audit.Records {
		if r.Action == action {
			out = append(out, r)
		}
	}
	return out
}

func (o *overlap) settle() {
	o.q.Get(overlapAgent)
	o.q.Wait()
}

func TestOneEntryEndingWhileAnotherHoldsIsNotARelease(t *testing.T) {
	o := newOverlap(nil)
	if _, err := o.q.Add(domain.Quarantine{Agent: overlapAgent, By: "alice", Until: t0.Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	o.crd = []domain.Quarantine{hand("AgentQuarantine hold", time.Time{})}
	o.clk.T = t0.Add(2 * time.Minute)
	o.settle()
	if _, ok := o.q.Get(overlapAgent); !ok {
		t.Fatal("the AgentQuarantine still holds the agent")
	}
	if n := o.kinds(domain.KindReleased); n != 0 || len(o.audited("agent.release")) != 0 {
		t.Fatalf("released while another quarantine holds: %+v %+v", o.sink.events, o.audit.Records)
	}
	if n := o.kinds(domain.KindQuarantineEnded); n != 1 {
		t.Fatalf("want one entry-ended event, got %d: %+v", n, o.sink.events)
	}
	ends := o.audited("agent.quarantine.end")
	if len(ends) != 1 || ends[0].Detail["still_held_by"] != "AgentQuarantine hold" || ends[0].Detail["cause"] != "expired" {
		t.Fatalf("entry-end audit: %+v", o.audit.Records)
	}
	// Its owner deletes the last one: now the agent is free.
	o.crd = nil
	o.clk.T = t0.Add(3 * time.Minute)
	o.settle()
	if _, ok := o.q.Get(overlapAgent); ok {
		t.Fatal("agent still held")
	}
	if n := o.kinds(domain.KindReleased); n != 1 {
		t.Fatalf("want one release once nothing holds, got %d: %+v", n, o.sink.events)
	}
	rel := o.audited("agent.release")
	if len(rel) != 1 || rel[0].Detail["cause"] != "deleted" {
		t.Fatalf("release audit: %+v", o.audit.Records)
	}
}

func TestTwoHandMadeEntriesEndingTogetherRecordOneRelease(t *testing.T) {
	o := newOverlap(nil)
	o.crd = []domain.Quarantine{hand("AgentQuarantine one", t0.Add(time.Minute)), hand("AgentQuarantine two", t0.Add(time.Minute))}
	o.q.SetSource(func() []domain.Quarantine { return slices.Clone(o.crd) }) // crdFrom is now: both ended after it
	o.clk.T = t0.Add(2 * time.Minute)
	o.settle()
	if n := o.kinds(domain.KindReleased); n != 1 {
		t.Fatalf("want one release for two entries that ended together, got %d: %+v", n, o.sink.events)
	}
	if n := len(o.audited("agent.release")); n != 1 {
		t.Fatalf("want one agent.release, got %+v", o.audit.Records)
	}
	if n := o.kinds(domain.KindQuarantineEnded); n != 1 {
		t.Fatalf("the other entry's end is recorded as an end: %+v", o.sink.events)
	}
}

func TestEntriesEndingOneAfterTheOtherReleaseOnTheLast(t *testing.T) {
	o := newOverlap(nil)
	o.crd = []domain.Quarantine{hand("AgentQuarantine one", t0.Add(time.Minute)), hand("AgentQuarantine two", t0.Add(3*time.Minute))}
	o.clk.T = t0.Add(2 * time.Minute)
	o.settle()
	if o.kinds(domain.KindReleased) != 0 || o.kinds(domain.KindQuarantineEnded) != 1 {
		t.Fatalf("first end: %+v", o.sink.events)
	}
	o.clk.T = t0.Add(4 * time.Minute)
	o.settle()
	if o.kinds(domain.KindReleased) != 1 || o.kinds(domain.KindQuarantineEnded) != 1 {
		t.Fatalf("last end: %+v", o.sink.events)
	}
}

// A manual release lifts the runtime entry only: while an AgentQuarantine
// still names the agent it is not a release of the agent.
func TestManualLiftWhileAHandMadeEntryHoldsIsNotARelease(t *testing.T) {
	o := newOverlap(nil)
	if _, err := o.q.Add(domain.Quarantine{Agent: overlapAgent, By: "alice"}); err != nil {
		t.Fatal(err)
	}
	if held := o.q.HeldAfterLift(overlapAgent); len(held) != 0 {
		t.Fatalf("nothing else holds yet: %+v", held)
	}
	o.crd = []domain.Quarantine{hand("AgentQuarantine hold", time.Time{})}
	held := o.q.HeldAfterLift(overlapAgent)
	if len(held) != 1 || held[0].By != "AgentQuarantine hold" {
		t.Fatalf("HeldAfterLift: %+v", held)
	}
	if err := o.q.Lift(overlapAgent); err != nil {
		t.Fatal(err)
	}
	if o.kinds(domain.KindReleased) != 0 || o.kinds(domain.KindQuarantineEnded) != 1 {
		t.Fatalf("lift while held: %+v", o.sink.events)
	}
	if _, ok := o.q.Get(overlapAgent); !ok {
		t.Fatal("the AgentQuarantine must still hold")
	}
	// Without the other one a lift is a release.
	o.crd = nil
	if _, err := o.q.Add(domain.Quarantine{Agent: overlapAgent, By: "alice"}); err != nil {
		t.Fatal(err)
	}
	if err := o.q.Lift(overlapAgent); err != nil {
		t.Fatal(err)
	}
	if o.kinds(domain.KindReleased) != 1 {
		t.Fatalf("lift of the last entry: %+v", o.sink.events)
	}
}

// With a shared store the entries of the store count too: a playbook's
// stored quarantine that expires while a hand-made entry in the store holds.
func TestStoredEntryEndingWhileAStoredHandMadeEntryHolds(t *testing.T) {
	st := &fakes2Store{}
	o := newOverlap(&st.sharedQuarantines)
	o.q.Store = st
	if _, err := o.q.Add(domain.Quarantine{Agent: overlapAgent, By: "playbook", Until: t0.Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	st.extra = []domain.Quarantine{hand("AgentQuarantine hold", time.Time{})}
	o.clk.T = t0.Add(2 * time.Minute)
	o.settle()
	if o.kinds(domain.KindReleased) != 0 || o.kinds(domain.KindQuarantineEnded) != 1 || len(o.audited("agent.release")) != 0 {
		t.Fatalf("stored end while held: %+v %+v", o.sink.events, o.audit.Records)
	}
}

// fakes2Store lists a hand-made entry beside the one the API stored, as
// kubestate does for an AgentQuarantine made by hand.
type fakes2Store struct {
	sharedQuarantines
	extra []domain.Quarantine
}

func (s *fakes2Store) List(ctx context.Context) ([]domain.Quarantine, error) {
	es, err := s.sharedQuarantines.List(ctx)
	return append(es, s.extra...), err
}

// When the holders cannot be read the end is not claimed as a release: the
// control fails closed on what the log says.
func TestEndWithUnreadableStoreIsNotARelease(t *testing.T) {
	st := &flakyStore{}
	o := newOverlap(&st.sharedQuarantines)
	o.q.Store = st
	o.crd = []domain.Quarantine{hand("AgentQuarantine x", t0.Add(time.Minute))}
	o.q.SetSource(func() []domain.Quarantine { return slices.Clone(o.crd) })
	st.listErr = errors.New("api server down")
	o.clk.T = t0.Add(2 * time.Minute)
	o.settle()
	if o.kinds(domain.KindReleased) != 0 || len(o.audited("agent.release")) != 0 {
		t.Fatalf("a release claimed with the store unread: %+v %+v", o.sink.events, o.audit.Records)
	}
	ends := o.audited("agent.quarantine.end")
	if o.kinds(domain.KindQuarantineEnded) != 1 || len(ends) != 1 || ends[0].Detail["still_held_by"] != "unknown" {
		t.Fatalf("want an end with unknown holders: %+v %+v", o.sink.events, o.audit.Records)
	}
}

// otherReplicaStore ends every expiry itself, as another replica that won the
// Expire would: the entry is gone and this replica's Expire reports false.
type otherReplicaStore struct{ sharedQuarantines }

func (s *otherReplicaStore) Expire(ctx context.Context, agent string, _ time.Time) (bool, error) {
	_, err := s.Delete(ctx, agent)
	return false, err
}

// An end that leaves the release to one queued behind it must not lose the
// release when that one is not this replica's to record (another replica
// ended it in the store): the agent is free, so the log says so (B560 audit).
func TestReleaseLeftToAnEndAnotherReplicaRecordedIsNotLost(t *testing.T) {
	st := &otherReplicaStore{}
	o := newOverlap(&st.sharedQuarantines)
	o.q.Store = st
	ended := t0.Add(time.Minute)
	stored := domain.Quarantine{Agent: overlapAgent, By: "playbook", Source: "api", Until: ended}
	if err := st.Put(context.Background(), stored); err != nil {
		t.Fatal(err)
	}
	o.clk.T = t0.Add(2 * time.Minute)
	// The hand-made entry's end and the stored entry's end are queued
	// together, in that order.
	o.q.mu.Lock()
	o.q.enqueue(expiry{e: hand("AgentQuarantine one", ended), at: o.clk.T})
	o.q.enqueue(expiry{e: stored, at: o.clk.T, store: st})
	o.q.mu.Unlock()
	o.q.Wait()
	if _, ok := o.q.Get(overlapAgent); ok {
		t.Fatal("nothing holds the agent")
	}
	if o.kinds(domain.KindReleased) != 1 || len(o.audited("agent.release")) != 1 {
		t.Fatalf("the agent is free and no release was recorded: %+v %+v", o.sink.events, o.audit.Records)
	}
}

// A manual lift whose other holders cannot be read (the shared store was
// never read) is not claimed as a release either, in the decision log or in
// what the Scan API audits (B560 audit).
func TestManualLiftWithUnreadableStoreIsNotARelease(t *testing.T) {
	st := &flakyStore{listErr: errors.New("api server down")}
	o := newOverlap(&st.sharedQuarantines)
	o.q.Store = st
	if _, err := o.q.Add(domain.Quarantine{Agent: overlapAgent, By: "alice"}); err != nil {
		t.Fatal(err)
	}
	if held := o.q.HeldAfterLift(overlapAgent); QuarantineActors(held) != "unknown" {
		t.Fatalf("HeldAfterLift with the store unread: %+v", held)
	}
	if err := o.q.Lift(overlapAgent); err != nil {
		t.Fatal(err)
	}
	if o.kinds(domain.KindReleased) != 0 || o.kinds(domain.KindQuarantineEnded) != 1 {
		t.Fatalf("a release claimed with the store unread: %+v", o.sink.events)
	}
}
