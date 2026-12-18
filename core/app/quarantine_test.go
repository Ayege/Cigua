package app

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
	"github.com/ayege/cigua/core/ports/fakes"
)

func TestQuarantines(t *testing.T) {
	clk := &fakes.Clock{T: t0}
	q := &Quarantines{Clock: clk}
	for _, bad := range []domain.Quarantine{{Agent: "spiffe://a/*", By: "alice"}, {Agent: "spiffe://a/b"}, {Agent: "spiffe://a/b", By: "spiffe://a/b"}} {
		if _, err := q.Add(bad); err == nil {
			t.Errorf("%+v must be refused", bad)
		}
	}
	if _, err := q.Add(domain.Quarantine{Agent: "spiffe://a/b", By: "alice", Reason: "hijacked"}); err != nil {
		t.Fatal(err)
	}
	q.SetSource(func() []domain.Quarantine {
		return []domain.Quarantine{{Agent: "spiffe://a/c", Source: "crd", Until: t0.Add(time.Minute)}}
	})
	if _, ok := q.Get("spiffe://a/b"); !ok {
		t.Fatal("runtime entry")
	}
	if _, ok := q.Get("spiffe://a/c"); !ok {
		t.Fatal("CRD entry")
	}
	if len(q.List()) != 2 {
		t.Fatalf("list: %+v", q.List())
	}
	// B130: a caller bound to a pattern lists only the agents it matches.
	if got := q.ListWithin("spiffe://a/b*"); len(got) != 1 || got[0].Agent != "spiffe://a/b" {
		t.Fatalf("ListWithin: %+v", got)
	}
	// B129: Liftable answers what Lift would do, without lifting: only a
	// runtime entry can be lifted, a CRD entry is deleted by its owner.
	if err := q.Liftable("spiffe://a/b"); err != nil {
		t.Fatalf("Liftable(runtime) = %v", err)
	}
	if err := q.Liftable("spiffe://a/c"); !errors.Is(err, ErrNoRuntimeQuarantine) {
		t.Fatalf("Liftable(CRD) = %v, want ErrNoRuntimeQuarantine", err)
	}
	if _, ok := q.Get("spiffe://a/b"); !ok {
		t.Fatal("Liftable lifted the quarantine")
	}
	clk.T = clk.T.Add(2 * time.Minute)
	if _, ok := q.Get("spiffe://a/c"); ok {
		t.Fatal("expired entry")
	}
	if err := q.Lift("spiffe://a/b"); err != nil {
		t.Fatal(err)
	}
	if err := q.Lift("spiffe://a/b"); !errors.Is(err, ErrNoRuntimeQuarantine) {
		t.Fatalf("second lift = %v, want ErrNoRuntimeQuarantine", err)
	}
	if _, ok := (*Quarantines)(nil).Get("x"); ok {
		t.Fatal("nil")
	}
}

func TestRuntimeQuarantineExpiryIsRecorded(t *testing.T) {
	clk := &fakes.Clock{T: t0}
	sink := &decisionSink{}
	q := &Quarantines{Clock: clk, Decisions: &DecisionLog{Publisher: sink, Clock: clk, IDs: &fakes.IDGen{}}}
	if _, err := q.Add(domain.Quarantine{Agent: "spiffe://a/b", By: "alice", Reason: "incident", Until: t0.Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	clk.T = t0.Add(2 * time.Minute)
	for range 3 { // read on every request: the release is recorded once
		if _, ok := q.Get("spiffe://a/b"); ok {
			t.Fatal("expired quarantine still applies")
		}
	}
	q.Wait()
	released := releases(sink.events, "spiffe://a/b")
	if released != 1 {
		t.Fatalf("want one release event for the expiry, got %d: %+v", released, sink.events)
	}
	if len(q.runtime) != 0 {
		t.Fatalf("expired entry kept in memory: %+v", q.runtime)
	}
	if q.Lift("spiffe://a/b") == nil {
		t.Fatal("an expired quarantine has nothing left to lift")
	}
}

// sharedQuarantines is a ports.QuarantineStore in memory: what two guard
// replicas share. A hand-made entry is never deleted: Expire marks the end
// it reached and List leaves it out, as kubestate does (B81).
type sharedQuarantines struct {
	mu      sync.Mutex
	entries map[string]domain.Quarantine
	ended   map[string]time.Time // hand-made entries: the until whose end was recorded
	expires int
}

func (s *sharedQuarantines) Put(_ context.Context, q domain.Quarantine) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.keep(q)
	return nil
}

func (s *sharedQuarantines) Create(_ context.Context, q domain.Quarantine) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if cur, ok := s.entries[q.Agent]; ok && live(cur, q.Since) {
		return ports.ErrExists
	}
	s.keep(q)
	return nil
}

// keep stores q; the caller holds s.mu.
func (s *sharedQuarantines) keep(q domain.Quarantine) {
	if s.entries == nil {
		s.entries = map[string]domain.Quarantine{}
	}
	s.entries[q.Agent] = q
}

func (s *sharedQuarantines) Delete(_ context.Context, agent string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.entries[agent]
	delete(s.entries, agent)
	return ok, nil
}

func (s *sharedQuarantines) Expire(_ context.Context, agent string, now time.Time) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.expires++
	e, ok := s.entries[agent]
	switch {
	case !ok || live(e, now) || s.ended[agent].Equal(e.Until):
		return false, nil
	case e.Source == "api":
		delete(s.entries, agent)
	default:
		if s.ended == nil {
			s.ended = map[string]time.Time{}
		}
		s.ended[agent] = e.Until
	}
	return true, nil
}

func (s *sharedQuarantines) List(context.Context) ([]domain.Quarantine, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]domain.Quarantine, 0, len(s.entries))
	for _, e := range s.entries {
		if until, ok := s.ended[e.Agent]; e.Source == "api" || !ok || !until.Equal(e.Until) {
			out = append(out, e)
		}
	}
	return out, nil
}

func releases(events []domain.DecisionEvent, agent string) (n int) {
	for _, e := range events {
		if e.Kind == domain.KindReleased && e.Agent == agent {
			n++
		}
	}
	return n
}

// A quarantine kept in the shared store expires like one kept in memory:
// one release event for the fleet and the stored entry is deleted. A
// resource made by hand is released once too, and kept for its owner (B81).
func TestStoredQuarantineExpiryIsRecordedOnceAndDeleted(t *testing.T) {
	clk := &fakes.Clock{T: t0}
	sink, st := &decisionSink{}, &sharedQuarantines{}
	log := &DecisionLog{Publisher: sink, Clock: clk, IDs: &fakes.IDGen{}}
	a := &Quarantines{Clock: clk, Store: st, Decisions: log}
	b := &Quarantines{Clock: clk, Store: st, Decisions: log}
	agent := "spiffe://a/b"
	if _, err := a.Add(domain.Quarantine{Agent: agent, By: "alice", Reason: "incident", Until: t0.Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	// A resource an operator made by hand is theirs to delete.
	_ = st.Put(context.Background(), domain.Quarantine{Agent: "spiffe://a/byhand", By: "AgentQuarantine x", Source: "crd", Until: t0.Add(time.Minute)})
	if _, ok := b.Get(agent); !ok {
		t.Fatal("not quarantined on the other replica")
	}
	clk.T = t0.Add(2 * time.Minute)
	for range 3 {
		for _, q := range []*Quarantines{a, b} {
			if _, ok := q.Get(agent); ok {
				t.Fatal("expired quarantine still applies")
			}
			if len(q.List()) != 0 {
				t.Fatalf("expired entries listed: %+v", q.List())
			}
			q.Wait()
		}
	}
	if n := releases(sink.events, agent); n != 1 {
		t.Fatalf("want one release event for the expiry across replicas, got %d: %+v", n, sink.events)
	}
	if n := releases(sink.events, "spiffe://a/byhand"); n != 1 {
		t.Fatalf("want one release event for the hand-made resource across replicas, got %d: %+v", n, sink.events)
	}
	if _, kept := st.entries[agent]; kept {
		t.Fatal("the expired entry was left in the store")
	}
	if _, kept := st.entries["spiffe://a/byhand"]; !kept {
		t.Fatal("a hand-made resource must not be deleted by the guard")
	}
	// A new incident after the expiry is a fresh quarantine.
	if _, err := b.Add(domain.Quarantine{Agent: agent, By: "bob", Reason: "incident 2"}); err != nil {
		t.Fatal(err)
	}
	if got, ok := a.Get(agent); !ok || got.By != "bob" {
		t.Fatalf("second quarantine: %+v %v", got, ok)
	}
	a.Wait()
	b.Wait()
	if n := releases(sink.events, agent); n != 1 {
		t.Fatalf("a live quarantine must not be released: %+v", sink.events)
	}
}

// stuckSink is a decision sink that does not answer until released.
type stuckSink struct {
	release chan struct{}
	mu      sync.Mutex
	events  []domain.DecisionEvent
	bounded []bool // per event: the publish context had a deadline
}

func (s *stuckSink) PublishDecisions(ctx context.Context, es ...domain.DecisionEvent) error {
	_, bounded := ctx.Deadline()
	<-s.release
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, e := range es {
		s.events = append(s.events, e)
		s.bounded = append(s.bounded, bounded)
	}
	return nil
}

// returns fails the test when f is still running after a generous wait.
func returns(t *testing.T, what string, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { defer close(done); f() }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatalf("%s is blocked", what)
	}
}

// The quarantine check runs on every guarded request: observing an expiry
// must not make it wait for the decision sink.
func TestQuarantineCheckDoesNotWaitForDecisionSink(t *testing.T) {
	clk := &fakes.Clock{T: t0}
	sink := &stuckSink{release: make(chan struct{})}
	q := &Quarantines{Clock: clk}
	if _, err := q.Add(domain.Quarantine{Agent: "spiffe://a/b", By: "alice", Reason: "incident", Until: t0.Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	q.Decisions = &DecisionLog{Publisher: sink, Clock: clk, IDs: &fakes.IDGen{}}
	clk.T = t0.Add(2 * time.Minute)
	returns(t, "the check for an unrelated agent, with a stuck decision sink,", func() {
		for range 3 {
			if _, ok := q.Get("spiffe://some/other/agent"); ok {
				t.Error("unrelated agent quarantined")
			}
			if _, ok := q.Get("spiffe://a/b"); ok {
				t.Error("expired quarantine still applies")
			}
		}
	})
	close(sink.release)
	q.Wait()
	sink.mu.Lock()
	defer sink.mu.Unlock()
	if n := releases(sink.events, "spiffe://a/b"); n != 1 {
		t.Fatalf("want one release event once the sink answers, got %d: %+v", n, sink.events)
	}
	if !sink.bounded[0] {
		t.Fatal("the release was published with a context that never ends")
	}
}

// slowStore counts the calls the check makes and holds Expire until released.
type slowStore struct {
	sharedQuarantines
	release chan struct{}
	fail    error
	lists   int
}

func (s *slowStore) List(ctx context.Context) ([]domain.Quarantine, error) {
	s.mu.Lock()
	s.lists++
	s.mu.Unlock()
	return s.sharedQuarantines.List(ctx)
}

func (s *slowStore) Expire(ctx context.Context, agent string, now time.Time) (bool, error) {
	<-s.release
	if s.fail != nil {
		s.mu.Lock()
		s.expires++
		s.mu.Unlock()
		return false, s.fail
	}
	return s.sharedQuarantines.Expire(ctx, agent, now)
}

// With a shared store the check is one cached list: deleting an expired entry
// happens off the request path and is not asked again on every request.
func TestQuarantineCheckDoesNotWaitForStoreExpiry(t *testing.T) {
	clk := &fakes.Clock{T: t0}
	sink := &decisionSink{}
	st := &slowStore{release: make(chan struct{}), fail: errors.New("api server away")}
	q := &Quarantines{Clock: clk, Store: st, Decisions: &DecisionLog{Publisher: sink, Clock: clk, IDs: &fakes.IDGen{}}}
	if _, err := q.Add(domain.Quarantine{Agent: "spiffe://a/b", By: "alice", Reason: "incident", Until: t0.Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	clk.T = t0.Add(2 * time.Minute)
	const checks = 20
	returns(t, "the check, with a store that does not answer the delete,", func() {
		for range checks {
			if _, ok := q.Get("spiffe://a/b"); ok {
				t.Error("expired quarantine still applies")
			}
		}
	})
	close(st.release)
	q.Wait()
	if st.lists != checks {
		t.Fatalf("%d checks listed the store %d times", checks, st.lists)
	}
	if st.expires != 1 {
		t.Fatalf("%d checks asked the store to expire the entry %d times", checks, st.expires)
	}
	if n := releases(sink.events, "spiffe://a/b"); n != 0 {
		t.Fatalf("a delete that failed must not record a release: %+v", sink.events)
	}
	// The failed delete is tried again later, and then recorded.
	st.fail = nil
	clk.T = clk.T.Add(expireRetry)
	if _, ok := q.Get("spiffe://a/b"); ok {
		t.Fatal("expired quarantine still applies")
	}
	q.Wait()
	if n := releases(sink.events, "spiffe://a/b"); n != 1 || len(st.entries) != 0 {
		t.Fatalf("want the retry to delete and record once: %d releases, store %+v", n, st.entries)
	}
}

// More expiries than the worker may hold are kept for a later check, not lost.
func TestQuarantineExpiryBacklogIsBounded(t *testing.T) {
	clk := &fakes.Clock{T: t0}
	sink := &stuckSink{release: make(chan struct{})}
	q := &Quarantines{Clock: clk}
	const n = maxPendingExpiries + 50
	for i := range n {
		if _, err := q.Add(domain.Quarantine{Agent: fmt.Sprintf("spiffe://a/%d", i), By: "alice", Until: t0.Add(time.Minute)}); err != nil {
			t.Fatal(err)
		}
	}
	q.Decisions = &DecisionLog{Publisher: sink, Clock: clk, IDs: &fakes.IDGen{}}
	clk.T = t0.Add(2 * time.Minute)
	if l := q.List(); len(l) != 0 {
		t.Fatalf("expired entries listed: %d", len(l))
	}
	q.mu.Lock()
	queued, kept := len(q.pending), len(q.runtime)
	q.mu.Unlock()
	if queued > maxPendingExpiries || kept == 0 {
		t.Fatalf("backlog of %d with %d kept back, bound is %d", queued, kept, maxPendingExpiries)
	}
	close(sink.release)
	q.Wait()
	_ = q.List()
	q.Wait()
	sink.mu.Lock()
	defer sink.mu.Unlock()
	if len(sink.events) != n {
		t.Fatalf("want %d release events, got %d", n, len(sink.events))
	}
}

// flakyStore fails List while listErr is set, and has Expire return
// expireErr after it ended what it could.
type flakyStore struct {
	sharedQuarantines
	listErr, expireErr error
}

func (s *flakyStore) List(ctx context.Context) ([]domain.Quarantine, error) {
	if s.listErr != nil {
		return nil, s.listErr
	}
	return s.sharedQuarantines.List(ctx)
}

func (s *flakyStore) Expire(ctx context.Context, agent string, now time.Time) (bool, error) {
	ok, _ := s.sharedQuarantines.Expire(ctx, agent, now)
	return ok, s.expireErr
}

// An Expire that ended one entry and failed on another (kubestate: the
// runtime entry deleted, a hand-made one not marked) still has the release
// it made recorded: the deleted entry is not listed again, so no later
// check would record it.
func TestPartlyFailedExpireIsRecorded(t *testing.T) {
	clk := &fakes.Clock{T: t0}
	sink := &decisionSink{}
	var errs []string
	q := &Quarantines{Clock: clk, Store: &flakyStore{expireErr: errors.New("update refused")},
		Decisions: &DecisionLog{Publisher: sink, Clock: clk, IDs: &fakes.IDGen{}},
		OnError:   func(op string) { errs = append(errs, op) }}
	agent := "spiffe://a/b"
	if _, err := q.Add(domain.Quarantine{Agent: agent, By: "alice", Until: t0.Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	clk.T = t0.Add(2 * time.Minute)
	q.Get(agent)
	q.Wait()
	if n := releases(sink.events, agent); n != 1 {
		t.Fatalf("want the release that was made recorded, got %d: %+v", n, sink.events)
	}
	if fmt.Sprint(errs) != "[expire]" {
		t.Fatalf("the failed part must be reported: %v", errs)
	}
}

// A store read error never lifts the kill switch (B80): the last list read
// stands, and a guard that has not read the list yet holds agent traffic.
func TestQuarantineStoreErrorKeepsLast(t *testing.T) {
	clk := &fakes.Clock{T: t0}
	st := &flakyStore{}
	var errs []string
	q := &Quarantines{Clock: clk, Store: st, OnError: func(op string) { errs = append(errs, op) }}
	agent := "spiffe://a/b"
	if _, err := q.Add(domain.Quarantine{Agent: agent, By: "alice", Reason: "incident", Until: t0.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if _, ok := q.Get(agent); !ok {
		t.Fatal("not quarantined")
	}
	st.listErr = errors.New("cache read timed out")
	if got, ok := q.Get(agent); !ok || got.Reason != "incident" {
		t.Fatalf("a store read error lifted the quarantine: %+v %v", got, ok)
	}
	if l := q.List(); len(l) != 1 || l[0].Agent != agent {
		t.Fatalf("a store read error emptied the list: %+v", l)
	}
	if _, ok := q.Get("spiffe://a/other"); ok {
		t.Fatal("the last list read quarantines only its agents")
	}
	// The last list still ends on time.
	clk.T = t0.Add(2 * time.Hour)
	if _, ok := q.Get(agent); ok {
		t.Fatal("an entry of the last list outlived its expiry")
	}
	if len(errs) == 0 || errs[0] != "list" {
		t.Fatalf("store read errors must be reported: %v", errs)
	}

	cold := &Quarantines{Clock: clk, Store: &flakyStore{listErr: errors.New("not synced")}}
	got, ok := cold.Get(agent)
	if !ok || !strings.Contains(got.BlockReason(), "could not be read") {
		t.Fatalf("a guard that never read the list must hold agent traffic: %+v %v", got, ok)
	}
	if _, ok := cold.Get(""); ok {
		t.Fatal("a request without an identity is not an agent's")
	}
}

// B344: the cold-start hold is visible. Until the guard has read the shared
// store once it holds every agent identity; List shows that as one entry
// for "*" (to every caller, since it holds each caller's agents too), and
// OnHold reports its start and its end once each.
func TestColdStartHoldIsListedAndReported(t *testing.T) {
	clk := &fakes.Clock{T: t0}
	st := &flakyStore{listErr: errors.New("not synced")}
	var held []bool
	q := &Quarantines{Clock: clk, Store: st, OnHold: func(h bool) { held = append(held, h) }}
	for range 3 {
		if _, ok := q.Get("spiffe://a/b"); !ok {
			t.Fatal("a guard that never read the list must hold agent traffic")
		}
	}
	clk.T = t0.Add(time.Second)
	for _, l := range [][]domain.Quarantine{q.List(), q.ListWithin("spiffe://a/b*")} {
		if len(l) != 1 || l[0].Agent != "*" || l[0].Source != "guard" || l[0].By != "cigua-guard" ||
			!strings.Contains(l[0].Reason, "could not be read") || !l[0].Since.Equal(t0) {
			t.Fatalf("the hold must be listed as one entry for every agent since it began: %+v", l)
		}
	}
	if fmt.Sprint(held) != "[true]" {
		t.Fatalf("the start of the hold must be reported once: %v", held)
	}
	st.listErr = nil
	if _, ok := q.Get("spiffe://a/b"); ok {
		t.Fatal("the hold outlived the first read")
	}
	if l := q.List(); len(l) != 0 {
		t.Fatalf("the hold is still listed: %+v", l)
	}
	// A later read error keeps the last list: no hold.
	st.listErr = errors.New("cache read timed out")
	q.Get("spiffe://a/b")
	if l := q.List(); len(l) != 0 || fmt.Sprint(held) != "[true false]" {
		t.Fatalf("the end of the hold must be reported once: %v, list %+v", held, l)
	}
}

// The hold's start and end are reported in order under concurrent checks
// while the store's first read succeeds: a reported start always gets its
// end.
func TestColdStartHoldReportsUnderConcurrency(t *testing.T) {
	for range 50 {
		st := &switchedStore{}
		st.err.Store(errors.New("not synced"))
		var mu sync.Mutex
		var held []bool
		q := &Quarantines{Clock: &fakes.Clock{T: t0}, Store: st, OnHold: func(h bool) { mu.Lock(); held = append(held, h); mu.Unlock() }}
		var wg sync.WaitGroup
		for i := range 8 {
			wg.Go(func() {
				for j := range 20 {
					if i == 0 && j == 10 {
						st.err.Store(errNone)
					}
					q.Get("spiffe://a/b")
				}
			})
		}
		wg.Wait()
		q.Get("spiffe://a/b")
		if got := fmt.Sprint(held); got != "[true false]" && got != "[]" {
			t.Fatalf("hold reports out of order or unmatched: %s", got)
		}
	}
}

var errNone = errors.New("")

// switchedStore lists nothing, or fails with err (errNone: no error).
type switchedStore struct {
	sharedQuarantines
	err atomic.Value
}

func (s *switchedStore) List(ctx context.Context) ([]domain.Quarantine, error) {
	if err := s.err.Load().(error); err != errNone {
		return nil, err
	}
	return s.sharedQuarantines.List(ctx)
}

// An expiry is written to the audit log that holds the manual quarantine
// and release (Phase 20, B82): once, by the replica that released it.
func TestQuarantineExpiryIsAudited(t *testing.T) {
	clk := &fakes.Clock{T: t0}
	st := &sharedQuarantines{}
	memAudit, auditA, auditB := &fakes.Auditor{}, &fakes.Auditor{}, &fakes.Auditor{}
	mem := &Quarantines{Clock: clk, Audit: memAudit}
	a := &Quarantines{Clock: clk, Store: st, Audit: auditA}
	b := &Quarantines{Clock: clk, Store: st, Audit: auditB}
	until := t0.Add(time.Minute)
	for _, q := range []*Quarantines{mem, a} {
		if _, err := q.Add(domain.Quarantine{Agent: "spiffe://a/b", By: "alice", Reason: "incident", Until: until}); err != nil {
			t.Fatal(err)
		}
	}
	clk.T = t0.Add(2 * time.Minute)
	for range 3 {
		for _, q := range []*Quarantines{mem, a, b} {
			if _, ok := q.Get("spiffe://a/b"); ok {
				t.Fatal("expired quarantine still applies")
			}
			q.Wait()
		}
	}
	want := domain.AuditRecord{Time: clk.T, Actor: "cigua-guard", Action: "agent.release", Subject: "spiffe://a/b",
		Detail: map[string]string{"cause": "expired", "until": until.Format(time.RFC3339), "source": "api"}}
	if len(memAudit.Records) != 1 || fmt.Sprint(memAudit.Records[0]) != fmt.Sprint(want) {
		t.Fatalf("memory: want %+v, got %+v", want, memAudit.Records)
	}
	if n := len(auditA.Records) + len(auditB.Records); n != 1 {
		t.Fatalf("shared store: want one record across replicas, got %+v and %+v", auditA.Records, auditB.Records)
	}

	var errs []string
	broken := &Quarantines{Clock: clk, Audit: &fakes.Auditor{Err: errors.New("disk full")}, OnError: func(op string) { errs = append(errs, op) }}
	if _, err := broken.Add(domain.Quarantine{Agent: "spiffe://a/c", By: "alice", Until: clk.T.Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	clk.T = clk.T.Add(2 * time.Minute)
	broken.Get("spiffe://a/c")
	broken.Wait()
	if fmt.Sprint(errs) != "[audit]" {
		t.Fatalf("a record the audit log refused must be reported: %v", errs)
	}
}

// The end of a hand-made AgentQuarantine read from the rendered config is
// recorded once, like a runtime one, and the entry stays for its owner to
// delete (B81). One that had ended before the guard started is not
// recorded again; a renewed one is recorded at its new end.
func TestHandMadeQuarantineExpiryIsRecordedOnce(t *testing.T) {
	clk := &fakes.Clock{T: t0}
	sink := &decisionSink{}
	q := &Quarantines{Clock: clk, Decisions: &DecisionLog{Publisher: sink, Clock: clk, IDs: &fakes.IDGen{}}}
	byHand := domain.Quarantine{Agent: "spiffe://a/byhand", Reason: "manual", By: "AgentQuarantine x", Source: "crd", Until: t0.Add(time.Minute)}
	ended := domain.Quarantine{Agent: "spiffe://a/old", By: "AgentQuarantine y", Source: "crd", Until: t0.Add(-time.Minute)}
	var mu sync.Mutex
	src := []domain.Quarantine{byHand, ended}
	q.SetSource(func() []domain.Quarantine { mu.Lock(); defer mu.Unlock(); return src })
	if _, ok := q.Get(byHand.Agent); !ok {
		t.Fatal("not quarantined")
	}
	clk.T = t0.Add(2 * time.Minute)
	for range 3 {
		if _, ok := q.Get(byHand.Agent); ok {
			t.Fatal("expired quarantine still applies")
		}
		if l := q.List(); len(l) != 0 {
			t.Fatalf("expired entries listed: %+v", l)
		}
		q.Wait()
	}
	if n := releases(sink.events, byHand.Agent); n != 1 {
		t.Fatalf("want one release event for the hand-made quarantine, got %d: %+v", n, sink.events)
	}
	if n := releases(sink.events, ended.Agent); n != 0 {
		t.Fatalf("an end from before the guard started is not this guard's to record: %+v", sink.events)
	}
	// Its owner extends it.
	mu.Lock()
	src = []domain.Quarantine{{Agent: byHand.Agent, By: byHand.By, Source: "crd", Until: t0.Add(10 * time.Minute)}, ended}
	mu.Unlock()
	if _, ok := q.Get(byHand.Agent); !ok {
		t.Fatal("renewed quarantine does not apply")
	}
	clk.T = t0.Add(11 * time.Minute)
	q.Get(byHand.Agent)
	q.Wait()
	if n := releases(sink.events, byHand.Agent); n != 2 {
		t.Fatalf("want the renewed quarantine's end recorded too, got %d: %+v", n, sink.events)
	}
}

// B343: a hand-made quarantine its owner deletes before its end is released
// like one that expires: a release event and an audit record with cause
// deleted, once per guard that applied it. One that ended first, and a
// runtime quarantine another replica lifted, record nothing more.
func TestDeletedHandMadeQuarantineIsReleased(t *testing.T) {
	byHand := domain.Quarantine{Agent: "spiffe://a/byhand", Reason: "manual", By: "AgentQuarantine x", Source: "crd"}
	ending := domain.Quarantine{Agent: "spiffe://a/ending", By: "AgentQuarantine y", Source: "crd", Until: t0.Add(time.Minute)}
	runtime := domain.Quarantine{Agent: "spiffe://a/runtime", By: "alice", Source: "api"}
	type source struct {
		set    func(q *Quarantines, es ...domain.Quarantine)
		shared *sharedQuarantines
	}
	rendered := func() source {
		var mu sync.Mutex
		var src []domain.Quarantine
		return source{set: func(q *Quarantines, es ...domain.Quarantine) {
			mu.Lock()
			defer mu.Unlock()
			if q.fromCRD == nil {
				q.SetSource(func() []domain.Quarantine { mu.Lock(); defer mu.Unlock(); return src })
			}
			src = es
		}}
	}
	stored := func() source {
		st := &sharedQuarantines{}
		return source{shared: st, set: func(q *Quarantines, es ...domain.Quarantine) {
			q.Store = st
			st.mu.Lock()
			defer st.mu.Unlock()
			st.entries = map[string]domain.Quarantine{}
			for _, e := range es {
				st.entries[e.Agent] = e
			}
		}}
	}
	for name, src := range map[string]source{"rendered config": rendered(), "shared store": stored()} {
		t.Run(name, func(t *testing.T) {
			clk := &fakes.Clock{T: t0}
			sink, audit := &decisionSink{}, &fakes.Auditor{}
			q := &Quarantines{Clock: clk, Audit: audit, Decisions: &DecisionLog{Publisher: sink, Clock: clk, IDs: &fakes.IDGen{}}}
			all := []domain.Quarantine{byHand, ending}
			if src.shared != nil {
				all = append(all, runtime)
			}
			src.set(q, all...)
			for _, e := range all {
				if _, ok := q.Get(e.Agent); !ok {
					t.Fatalf("%s not quarantined", e.Agent)
				}
			}
			// ending ends; then every entry is deleted.
			clk.T = t0.Add(2 * time.Minute)
			q.Get(ending.Agent)
			q.Wait()
			src.set(q)
			for range 3 {
				if _, ok := q.Get(byHand.Agent); ok {
					t.Fatal("a deleted quarantine still applies")
				}
				q.Wait()
			}
			for agent, want := range map[string]int{byHand.Agent: 1, ending.Agent: 1, runtime.Agent: 0} {
				if n := releases(sink.events, agent); n != want {
					t.Errorf("%s: %d release events, want %d: %+v", agent, n, want, sink.events)
				}
			}
			var deleted []domain.AuditRecord
			for _, r := range audit.Records {
				if r.Detail["cause"] == "deleted" {
					deleted = append(deleted, r)
				}
			}
			want := domain.AuditRecord{Time: clk.T, Actor: "cigua-guard", Action: "agent.release", Subject: byHand.Agent,
				Detail: map[string]string{"cause": "deleted", "by": byHand.By, "source": "crd"}}
			if len(deleted) != 1 || fmt.Sprint(deleted[0]) != fmt.Sprint(want) {
				t.Fatalf("want the deletion audited once as %+v, got %+v", want, audit.Records)
			}
		})
	}
}

// B343: a read of the shared store that lists a hand-made entry, and is
// overtaken by a later read that no longer lists it, is stale: applied
// last, it would bring the entry back and record its deletion twice.
func TestStaleStoreReadDoesNotReleaseTwice(t *testing.T) {
	clk := &fakes.Clock{T: t0}
	sink := &decisionSink{}
	byHand := domain.Quarantine{Agent: "spiffe://a/byhand", Reason: "manual", By: "AgentQuarantine x", Source: "crd"}
	st := &heldList{}
	st.keep(byHand)
	q := &Quarantines{Clock: clk, Store: st, Decisions: &DecisionLog{Publisher: sink, Clock: clk, IDs: &fakes.IDGen{}}}
	if _, ok := q.Get(byHand.Agent); !ok {
		t.Fatal("not quarantined")
	}
	st.hold, st.listed = make(chan struct{}), make(chan struct{})
	done := make(chan struct{})
	go func() { defer close(done); q.Get(byHand.Agent) }() // reads the entry, then waits
	<-st.listed
	if _, err := st.Delete(context.Background(), byHand.Agent); err != nil {
		t.Fatal(err)
	}
	if _, ok := q.Get(byHand.Agent); ok {
		t.Fatal("a deleted quarantine still applies")
	}
	close(st.hold)
	<-done
	q.Get(byHand.Agent)
	q.Wait()
	if n := releases(sink.events, byHand.Agent); n != 1 {
		t.Fatalf("%d release events, want 1: %+v", n, sink.events)
	}
}

// B343: the owner may change the end of a hand-made quarantine. Its deletion
// is told from its expiry by the end it had last, not the one first seen.
func TestDeletionIsToldFromExpiryByTheLastEnd(t *testing.T) {
	for name, tc := range map[string]struct {
		first, last time.Time
		want        int
	}{
		"extended, then deleted":                {t0.Add(time.Minute), t0.Add(time.Hour), 1},
		"end removed, then deleted":             {t0.Add(time.Minute), time.Time{}, 1},
		"shortened, ended on the other replica": {time.Time{}, t0.Add(time.Minute), 0},
	} {
		t.Run(name, func(t *testing.T) {
			clk := &fakes.Clock{T: t0}
			sink, st := &decisionSink{}, &sharedQuarantines{}
			q := &Quarantines{Clock: clk, Store: st, Decisions: &DecisionLog{Publisher: sink, Clock: clk, IDs: &fakes.IDGen{}}}
			e := domain.Quarantine{Agent: "spiffe://a/byhand", By: "AgentQuarantine x", Source: "crd"}
			for _, until := range []time.Time{tc.first, tc.last} {
				e.Until = until
				if err := st.Put(context.Background(), e); err != nil {
					t.Fatal(err)
				}
				if _, ok := q.Get(e.Agent); !ok {
					t.Fatal("not quarantined")
				}
			}
			clk.T = t0.Add(2 * time.Minute)
			if _, err := st.Delete(context.Background(), e.Agent); err != nil { // no longer listed
				t.Fatal(err)
			}
			q.Get(e.Agent)
			q.Wait()
			if n := releases(sink.events, e.Agent); n != tc.want {
				t.Fatalf("%d deletions recorded, want %d: %+v", n, tc.want, sink.events)
			}
		})
	}
}

// heldList is a shared store whose first List after hold is set returns
// what it read only once hold is closed, and closes listed when it has read.
type heldList struct {
	sharedQuarantines
	hold, listed chan struct{}
	held         atomic.Bool
}

func (s *heldList) List(ctx context.Context) ([]domain.Quarantine, error) {
	es, err := s.sharedQuarantines.List(ctx)
	if s.hold != nil && s.held.CompareAndSwap(false, true) {
		close(s.listed)
		<-s.hold
	}
	return es, err
}

// brokenDelete is a shared store whose deletes fail.
type brokenDelete struct{ *sharedQuarantines }

func (brokenDelete) Delete(context.Context, string) (bool, error) { return false, errStoreDown }

// TestStoredQuarantineLift: with a shared store, any replica lifts a
// quarantine another set, and the release is recorded once. Lifting what
// the store does not hold, or through a store that fails, is an error and
// records no release, so the decision log never shows one that did not
// happen. Liftable cannot tell from a cached list, so it leaves the
// decision to Lift.
func TestStoredQuarantineLift(t *testing.T) {
	clk := &fakes.Clock{T: t0}
	sink, st := &decisionSink{}, &sharedQuarantines{}
	log := &DecisionLog{Publisher: sink, Clock: clk, IDs: &fakes.IDGen{}}
	a := &Quarantines{Clock: clk, Store: st, Decisions: log}
	b := &Quarantines{Clock: clk, Store: st, Decisions: log}
	agent := "spiffe://a/b"
	if _, err := a.Add(domain.Quarantine{Agent: agent, By: "alice", Reason: "incident"}); err != nil {
		t.Fatal(err)
	}
	broken := &Quarantines{Clock: clk, Store: brokenDelete{st}, Decisions: log}
	if err := broken.Lift(agent); !errors.Is(err, errStoreDown) {
		t.Fatalf("lift through a failing store = %v, want its error", err)
	}
	if err := b.Liftable("spiffe://a/never"); err != nil {
		t.Fatalf("Liftable with a store = %v, want nil", err)
	}
	if err := b.Lift(agent); err != nil {
		t.Fatal(err)
	}
	if _, kept := st.entries[agent]; kept {
		t.Fatal("the lifted entry is still in the store")
	}
	if err := a.Lift(agent); !errors.Is(err, ErrNoRuntimeQuarantine) {
		t.Fatalf("second lift = %v, want ErrNoRuntimeQuarantine", err)
	}
	if n := releases(sink.events, agent); n != 1 {
		t.Fatalf("want one release, got %d: %+v", n, sink.events)
	}
}

// B501: AddNew never replaces a live runtime quarantine, in memory or in a
// shared store; an expired one is replaced.
func TestAddNewNeverReplacesALiveQuarantine(t *testing.T) {
	for name, store := range map[string]ports.QuarantineStore{"memory": nil, "shared store": &sharedQuarantines{}} {
		t.Run(name, func(t *testing.T) {
			clk := &fakes.Clock{T: t0}
			q := &Quarantines{Clock: clk, Store: store}
			agent := "spiffe://a/b"
			if _, err := q.Add(domain.Quarantine{Agent: agent, By: "alice", Reason: "hijacked", Until: t0.Add(time.Minute)}); err != nil {
				t.Fatal(err)
			}
			if _, err := q.AddNew(domain.Quarantine{Agent: agent, By: "playbook p", Reason: "fired"}); !errors.Is(err, ErrAlreadyQuarantined) {
				t.Fatalf("AddNew over a live quarantine: %v", err)
			}
			if got, _ := q.Get(agent); got.By != "alice" {
				t.Fatalf("quarantine = %+v, want alice's", got)
			}
			clk.T = t0.Add(2 * time.Minute)
			if _, err := q.AddNew(domain.Quarantine{Agent: agent, By: "playbook p", Reason: "fired"}); err != nil {
				t.Fatalf("AddNew after expiry: %v", err)
			}
			if got, ok := q.Get(agent); !ok || got.By != "playbook p" {
				t.Fatalf("quarantine = %+v %v, want the playbook's", got, ok)
			}
		})
	}
}
