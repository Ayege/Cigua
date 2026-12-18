package app

import (
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

// Quarantines is the kill switch (Phase 17.9): every guard blocks all
// traffic of a quarantined identity, requests and in-flight responses alike.
// Entries come from AgentQuarantine resources (hot-reloaded) and from the
// Scan API (immediate, for the 5-second target).
type Quarantines struct {
	Clock ports.Clock
	// Store shares runtime quarantines across guard replicas (ADR-0027), so
	// one Scan API call stops the agent at every guard. Nil: process memory.
	Store ports.QuarantineStore
	// Decisions records quarantines and releases (ADR-0029). Optional.
	Decisions *DecisionLog
	// Audit is the Phase 20 audit log, where the Scan API records manual
	// quarantines and releases; a release by expiry is written there too
	// (B82). Optional.
	Audit ports.Auditor
	// OnError is called with "list" when the shared store cannot be read
	// (the last list read stands, B80), with "expire" when an expired
	// stored entry could not be ended, and with "audit" when the audit log
	// refused the record of a release by expiry. Optional.
	OnError func(op string)
	// OnHold is called with true when the guard starts holding every agent
	// identity because it has not read the shared store yet, and with false
	// when the first read ends that hold: once each, in that order (B344).
	// Optional.
	OnHold func(held bool)

	mu      sync.Mutex
	runtime map[string]domain.Quarantine
	fromCRD func() []domain.Quarantine
	// crdFrom is when SetSource was called: a CRD-backed entry that ends
	// after it has its release recorded once (crdEnded holds those queued),
	// one that ended before was this guard's predecessor's to record (B81).
	crdFrom  time.Time
	crdEnded map[endKey]bool
	// crdLive and storeLive are the hand-made entries of the rendered
	// config and of the shared store that were live at the last look: one
	// no longer listed before its end was deleted by its owner (B343).
	crdLive, storeLive liveHandMade
	// storeSeq is the number (from listSeq) of the store read storeLive was
	// last updated from: a read that a later one overtook is stale, and
	// would bring back an entry already released (B343).
	storeSeq uint64
	// soonest is the earliest end among runtime entries (zero: none ends),
	// so a check scans them only when one may have expired.
	soonest time.Time
	// Expiries wait in pending for the worker: recording a release or
	// deleting a stored entry is I/O, never done by a request.
	pending []expiry
	tried   map[string]time.Time // stored entries: when their expiry was last queued
	idle    chan struct{}        // set while the worker runs; closed when it stops
	// lastStored is the last list read from the shared store: a read error
	// keeps it rather than lifting every stored quarantine (B80).
	lastStored atomic.Pointer[[]domain.Quarantine]
	listSeq    atomic.Uint64
	// holdNoted is the cold-start hold as reported through OnHold: 0 not
	// reported, 1 its start reported, 2 done (B344). It changes under
	// holdMu; heldSince is when the hold was first seen (Unix nanoseconds).
	holdNoted atomic.Int32
	heldSince atomic.Int64
	holdMu    sync.Mutex
}

const (
	// maxPendingExpiries bounds the worker's backlog; what does not fit stays
	// expired where it is and is queued by a later check.
	maxPendingExpiries = 1024
	// expireRetry spaces the attempts to delete one expired stored entry.
	expireRetry = time.Minute
)

// Quarantine refusals. Validate and Liftable return them before anything
// changes, so a caller can refuse a change before it audits it (B129).
var (
	// ErrQuarantineInvalid rejects an entry without one exact identity.
	ErrQuarantineInvalid = domain.Refusal(domain.ErrInvalid, "a quarantine names one agent identity (no globs) and an approver")
	// ErrAlreadyQuarantined: AddNew found a live runtime quarantine.
	ErrAlreadyQuarantined = domain.Refusal(domain.ErrConflict, "already quarantined")
	// ErrNoRuntimeQuarantine: Lift has nothing to release. A quarantine from
	// an AgentQuarantine made by hand is lifted by deleting the resource.
	ErrNoRuntimeQuarantine = domain.Refusal(domain.ErrNotFound, "no runtime quarantine (CRD quarantines are lifted by deleting the AgentQuarantine)")
)

// SetSource sets the function returning CRD-backed entries. The release of
// each one that ends from now on is recorded once, as for a runtime entry,
// and the entry stays until its owner deletes the resource (B81).
func (q *Quarantines) SetSource(f func() []domain.Quarantine) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.fromCRD, q.crdFrom = f, q.Clock.Now()
}

// Add quarantines an identity at runtime, replacing its runtime quarantine
// if it has one.
func (q *Quarantines) Add(e domain.Quarantine) (domain.Quarantine, error) {
	return q.addRecorded(e, false)
}

// AddNew is Add for an automatic action (a playbook): it never replaces a
// live runtime quarantine, which a person may have set since the caller
// checked, and returns ErrAlreadyQuarantined instead (B501).
func (q *Quarantines) AddNew(e domain.Quarantine) (domain.Quarantine, error) {
	return q.addRecorded(e, true)
}

func (q *Quarantines) addRecorded(e domain.Quarantine, createOnly bool) (domain.Quarantine, error) {
	got, err := q.add(e, createOnly)
	if err == nil {
		q.record(domain.DecisionEvent{Kind: domain.KindQuarantined, Action: domain.ActionBlock,
			Control: domain.ControlPolicy, Agent: got.Agent, Actor: got.By, Reasons: []string{got.Reason}})
	}
	return got, err
}

// Validate returns the error Add would refuse e with; nothing is stored.
func (q *Quarantines) Validate(e domain.Quarantine) error {
	if e.Agent == "" || strings.ContainsAny(e.Agent, "*?") || e.By == "" {
		return ErrQuarantineInvalid
	}
	if e.By == e.Agent {
		return errSelfQuarantine
	}
	return nil
}

var errSelfQuarantine = domain.Refusal(domain.ErrForbidden, "an agent cannot quarantine itself")

func (q *Quarantines) add(e domain.Quarantine, createOnly bool) (domain.Quarantine, error) {
	if err := q.Validate(e); err != nil {
		return e, err
	}
	e.Since, e.Source = q.Clock.Now(), "api"
	if q.Store != nil {
		ctx, cancel := storeCtx()
		defer cancel()
		if !createOnly {
			return e, q.Store.Put(ctx, e)
		}
		err := q.Store.Create(ctx, e)
		if errors.Is(err, ports.ErrExists) {
			err = ErrAlreadyQuarantined
		}
		return e, err
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if cur, ok := q.runtime[e.Agent]; createOnly && ok && live(cur, e.Since) {
		return e, ErrAlreadyQuarantined
	}
	if q.runtime == nil {
		q.runtime = map[string]domain.Quarantine{}
	}
	q.runtime[e.Agent] = e
	if !e.Until.IsZero() && (q.soonest.IsZero() || e.Until.Before(q.soonest)) {
		q.soonest = e.Until
	}
	return e, nil
}

// Lift releases a runtime quarantine: ErrNoRuntimeQuarantine when there is
// none, or the store's error. CRD-backed entries are lifted by deleting the
// resource, so the record of who decided stays in Kubernetes.
func (q *Quarantines) Lift(agent string) error {
	err := q.lift(agent)
	if err == nil {
		q.record(q.liftEvent(agent))
	}
	return err
}

// liftEvent is the decision event of a lift that succeeded: a release when
// nothing else holds the agent, else the end of that one entry (B560).
func (q *Quarantines) liftEvent(agent string) domain.DecisionEvent {
	e := domain.DecisionEvent{Kind: domain.KindReleased, Action: domain.ActionAllow, Control: domain.ControlPolicy, Agent: agent}
	if held := q.HeldAfterLift(agent); len(held) > 0 {
		e.Kind, e.Reasons = domain.KindQuarantineEnded, []string{"still quarantined by " + QuarantineActors(held)}
	}
	return e
}

// HeldAfterLift returns the live entries that keep agent quarantined when
// its runtime entry is lifted: AgentQuarantines made by hand, in the
// rendered config or in the shared store. A caller that audits the lift
// calls it first, and records the end of one entry rather than a release
// when it returns any (B560). When the holders cannot be read it returns one
// entry by "unknown", so no release is claimed. Nothing is changed.
func (q *Quarantines) HeldAfterLift(agent string) []domain.Quarantine {
	held, known := q.holders(agent, q.Clock.Now(), func(e domain.Quarantine) bool { return e.Source == "api" })
	if !known && len(held) == 0 {
		held = []domain.Quarantine{{Agent: agent, By: "unknown"}}
	}
	return held
}

// Liftable returns ErrNoRuntimeQuarantine when Lift would surely release
// nothing; nothing is changed. With a shared store it cannot tell: the
// store's list is a cache that may not show a quarantine set a moment ago,
// so only Lift's delete decides.
func (q *Quarantines) Liftable(agent string) error {
	if q.Store != nil {
		return nil
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if _, ok := q.runtime[agent]; !ok {
		return fmt.Errorf("agent %s: %w", agent, ErrNoRuntimeQuarantine)
	}
	return nil
}

func (q *Quarantines) lift(agent string) error {
	if q.Store != nil {
		ctx, cancel := storeCtx()
		defer cancel()
		ok, err := q.Store.Delete(ctx, agent)
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("agent %s: %w", agent, ErrNoRuntimeQuarantine)
		}
		return nil
	}
	if err := q.Liftable(agent); err != nil {
		return err
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	delete(q.runtime, agent)
	return nil
}

// holders returns the live entries that name agent, without those skip
// accepts (the entry that just ended or is being lifted), read afresh from
// the shared store; with a store that cannot be read the last list read
// stands. known is false when there is none: whether another entry holds
// the agent is then not known, and the caller must not claim a release.
// The cold-start hold is no entry: it ends by itself, and an entry that
// ended during it is still recorded.
func (q *Quarantines) holders(agent string, now time.Time, skip func(domain.Quarantine) bool) (out []domain.Quarantine, known bool) {
	take := func(es []domain.Quarantine) {
		for _, e := range es {
			if e.Agent == agent && live(e, now) && !skip(e) && !slices.ContainsFunc(out, func(o domain.Quarantine) bool { return o.By == e.By && o.Source == e.Source }) {
				out = append(out, e)
			}
		}
	}
	q.mu.Lock()
	store := q.Store
	if e, ok := q.runtime[agent]; ok {
		take([]domain.Quarantine{e})
	}
	if q.fromCRD != nil {
		take(q.fromCRD())
	}
	q.mu.Unlock()
	if store == nil {
		return out, true
	}
	ctx, cancel := storeCtx()
	es, err := store.List(ctx)
	cancel()
	if err != nil {
		q.failed("list")
		last := q.lastStored.Load()
		if last == nil {
			return out, false
		}
		es = *last
	}
	take(es)
	return out, true
}

// QuarantineActors lists who holds an agent: the actor of each entry.
func QuarantineActors(es []domain.Quarantine) string {
	names := make([]string, len(es))
	for i, e := range es {
		names[i] = e.By
	}
	return strings.Join(names, ", ")
}

// Get reports whether an identity is quarantined now. It runs on every
// guarded request: a map lookup, plus one cached list with a shared store.
// Until that list was read once, every identity is held (B80).
func (q *Quarantines) Get(agent string) (domain.Quarantine, bool) {
	if q == nil || agent == "" {
		return domain.Quarantine{}, false
	}
	now := q.Clock.Now()
	q.mu.Lock()
	store := q.Store
	q.sweep(now)
	crd := q.handMade(now)
	e, ok := q.runtime[agent]
	q.mu.Unlock()
	if ok && live(e, now) {
		return e, true
	}
	if store != nil {
		es, read := q.stored(store, now)
		if !read {
			return q.hold(agent, now), true
		}
		for _, e := range es {
			if e.Agent == agent {
				return e, true
			}
		}
	}
	for _, e := range crd {
		if e.Agent == agent && live(e, now) {
			return e, true
		}
	}
	return domain.Quarantine{}, false
}

// ListWithin is List for a caller bound to the identity pattern scope ("" for
// any agent): another agent's quarantine and reason are not listed, as for
// approvals (B130). The cold-start hold holds the caller's agents too, so it
// is listed to every caller.
func (q *Quarantines) ListWithin(scope string) []domain.Quarantine {
	return slices.DeleteFunc(q.List(), func(e domain.Quarantine) bool {
		return e.Source != holdSource && !domain.InScope(scope, e.Agent)
	})
}

// List returns the live entries, sorted by agent. While the shared store has
// not been read, every agent is held, and List shows that hold as one entry
// for "*" with source "guard" (B344).
func (q *Quarantines) List() []domain.Quarantine {
	if q == nil {
		return nil
	}
	now := q.Clock.Now()
	q.mu.Lock()
	store := q.Store
	q.sweep(now)
	crd := q.handMade(now)
	var out []domain.Quarantine
	seen := map[string]bool{}
	for _, e := range q.runtime {
		if live(e, now) {
			seen[e.Agent] = true
			out = append(out, e)
		}
	}
	q.mu.Unlock()
	add := func(es []domain.Quarantine) {
		for _, e := range es {
			if live(e, now) && !seen[e.Agent] {
				seen[e.Agent] = true
				out = append(out, e)
			}
		}
	}
	if store != nil {
		es, read := q.stored(store, now)
		if !read {
			out = append(out, q.hold("*", now))
		}
		add(es)
	}
	add(crd)
	sort.Slice(out, func(i, j int) bool { return out[i].Agent < out[j].Agent })
	return out
}

// sweep drops the runtime entries that expired and queues their release.
// The caller holds q.mu.
func (q *Quarantines) sweep(now time.Time) {
	if q.soonest.IsZero() || now.Before(q.soonest) {
		return
	}
	q.soonest = time.Time{}
	for agent, e := range q.runtime {
		if !live(e, now) && q.enqueue(expiry{e: e, at: now}) {
			delete(q.runtime, agent)
			continue
		}
		if !e.Until.IsZero() && (q.soonest.IsZero() || e.Until.Before(q.soonest)) {
			q.soonest = e.Until
		}
	}
}

// endKey names one end of one CRD-backed entry: a renewed until is a new end.
type endKey struct {
	agent, by string
	until     int64
}

func endOf(e domain.Quarantine) endKey { return endKey{e.Agent, e.By, e.Until.Unix()} }

// handMade returns the CRD-backed entries and queues the release of each one
// that ended since SetSource, once. The caller holds q.mu.
func (q *Quarantines) handMade(now time.Time) []domain.Quarantine {
	if q.fromCRD == nil {
		return nil
	}
	es := q.fromCRD()
	q.crdLive.removed(es, now, q.enqueue)
	for _, e := range es {
		if live(e, now) || !e.Until.After(q.crdFrom) {
			continue
		}
		k := endOf(e)
		if q.crdEnded[k] || !q.enqueue(expiry{e: e, at: now}) {
			continue
		}
		if q.crdEnded == nil {
			q.crdEnded = map[endKey]bool{}
		}
		q.crdEnded[k] = true
	}
	// Forget the ends of entries their owners deleted.
	if len(q.crdEnded) > len(es) {
		keep := make(map[endKey]bool, len(es))
		for _, e := range es {
			if k := endOf(e); q.crdEnded[k] {
				keep[k] = true
			}
		}
		q.crdEnded = keep
	}
	return es
}

const (
	// storeUnread is the reason an agent is held while the guard has not
	// read the shared store's list yet: the kill switch fails closed (B80).
	storeUnread = "the quarantine store could not be read yet; agent traffic is held until it can be"
	// guardActor is who holds and releases on the guard's own account.
	guardActor = "cigua-guard"
	// holdSource is the source of the cold-start hold's entry (B344).
	holdSource = "guard"
)

// hold is the entry that holds agent while the shared store has not been
// read (agent "*" in a listing: every agent), since the hold began (now
// when it was not reported).
func (q *Quarantines) hold(agent string, now time.Time) domain.Quarantine {
	since := now
	if ns := q.heldSince.Load(); ns != 0 {
		since = time.Unix(0, ns).UTC()
	}
	return domain.Quarantine{Agent: agent, Reason: storeUnread, By: guardActor, Source: holdSource, Since: since}
}

// holdStarted reports the start of the cold-start hold once, at now. The
// state is set before lastStored is read, so a first read that succeeds
// meanwhile either is seen here (no hold to report) or sees the state and
// reports the end (holdEnded).
func (q *Quarantines) holdStarted(now time.Time) {
	if q.holdNoted.Load() != 0 {
		return
	}
	q.holdMu.Lock()
	defer q.holdMu.Unlock()
	if q.holdNoted.Load() != 0 {
		return
	}
	q.holdNoted.Store(1)
	if q.lastStored.Load() != nil {
		q.holdNoted.Store(2)
		return
	}
	q.heldSince.Store(now.UnixNano())
	if q.OnHold != nil {
		q.OnHold(true)
	}
}

// holdEnded reports the end of a reported hold once: the store was read.
func (q *Quarantines) holdEnded() {
	if q.holdNoted.Load() != 1 {
		return
	}
	q.holdMu.Lock()
	defer q.holdMu.Unlock()
	if q.holdNoted.Load() != 1 {
		return
	}
	q.holdNoted.Store(2)
	if q.OnHold != nil {
		q.OnHold(false)
	}
}

// stored returns the live entries of the shared store and queues the expiry
// of the others. The store ends them (ports.QuarantineStore.Expire): what
// the API stored is deleted, a resource made by hand is kept for its owner
// and no longer listed (B81). When the store cannot be read, the last list
// read stands (its entries still end on time) and nothing is queued; read
// is false when there is none.
func (q *Quarantines) stored(store ports.QuarantineStore, now time.Time) (out []domain.Quarantine, read bool) {
	seq := q.listSeq.Add(1)
	ctx, cancel := storeCtx()
	es, err := store.List(ctx)
	cancel()
	if err != nil {
		q.failed("list")
		last := q.lastStored.Load()
		if last == nil {
			q.holdStarted(now)
			return nil, false
		}
		es = *last
	} else {
		q.lastStored.Store(&es)
		q.holdEnded()
	}
	out = make([]domain.Quarantine, 0, len(es))
	var expired []domain.Quarantine
	for _, e := range es {
		if live(e, now) {
			out = append(out, e)
		} else {
			expired = append(expired, e)
		}
	}
	if err != nil {
		return out, true
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if seq > q.storeSeq {
		q.storeSeq = seq
		q.storeLive.removed(es, now, q.enqueue)
	}
	if len(expired) == 0 {
		return out, true
	}
	for agent, at := range q.tried {
		if now.Sub(at) >= expireRetry {
			delete(q.tried, agent)
		}
	}
	for _, e := range expired {
		// The entry stays listed until the delete shows in the store's
		// cache, or for as long as the delete fails: ask once per interval.
		if _, recent := q.tried[e.Agent]; recent || !q.enqueue(expiry{e: e, at: now, store: store}) {
			continue
		}
		if q.tried == nil {
			q.tried = map[string]time.Time{}
		}
		q.tried[e.Agent] = now
	}
	return out, true
}

// expiry is an entry seen past its end: in memory (a runtime entry already
// dropped, or a CRD-backed one its owner deletes) or in the shared store
// (still to end). deleted marks a hand-made entry its owner deleted before
// its end (B343).
type expiry struct {
	e       domain.Quarantine
	at      time.Time
	store   ports.QuarantineStore
	deleted bool
	// more is set by the worker when another end of the same agent is
	// queued behind this one: that one records the release, if one is due.
	more bool
}

// liveHandMade holds the hand-made entries of one source that were live at
// the last look, by agent and resource.
type liveHandMade map[handKey]domain.Quarantine

type handKey struct{ agent, by string }

// removed queues, as deleted, the release of each entry of l that es no
// longer lists although it has not ended at now, and keeps the live
// hand-made entries of es for the next look. One whose release cannot be
// queued stays, and is tried again. An entry that ended is not a removal:
// its expiry records it. The caller holds q.mu; when es lists what l holds
// it allocates nothing.
func (l *liveHandMade) removed(es []domain.Quarantine, now time.Time, enqueue func(expiry) bool) {
	n, same := 0, true
	for _, e := range es {
		if e.Source == "crd" && live(e, now) {
			n++
			was, ok := (*l)[handKey{e.Agent, e.By}]
			same = same && ok && was.Until.Equal(e.Until)
		}
	}
	if same && n == len(*l) {
		return
	}
	listed := make(map[handKey]bool, len(es))
	next := make(liveHandMade, n)
	for _, e := range es {
		if e.Source != "crd" {
			continue
		}
		k := handKey{e.Agent, e.By}
		listed[k] = true
		if live(e, now) {
			next[k] = e
		}
	}
	for k, e := range *l {
		if !listed[k] && live(e, now) && !enqueue(expiry{e: e, at: now, deleted: true}) {
			next[k] = e
		}
	}
	*l = next
}

// enqueue hands an expiry to the worker, starting it when it is not running;
// false when the backlog is full. The caller holds q.mu.
func (q *Quarantines) enqueue(x expiry) bool {
	if len(q.pending) >= maxPendingExpiries {
		return false
	}
	q.pending = append(q.pending, x)
	if q.idle == nil {
		q.idle = make(chan struct{})
		go q.drain()
	}
	return true
}

func (q *Quarantines) drain() {
	// owed holds, by agent, an end that left the release to an end queued
	// behind it. When the last of those is not this replica's to record
	// (another replica ended it in the store), the release is recorded
	// here, so it is not lost (B560).
	owed := map[string]expiry{}
	for {
		q.mu.Lock()
		if len(q.pending) == 0 {
			q.pending = nil
			close(q.idle)
			q.idle = nil
			q.mu.Unlock()
			return
		}
		x := q.pending[0]
		q.pending = q.pending[1:]
		x.more = slices.ContainsFunc(q.pending, func(p expiry) bool { return p.e.Agent == x.e.Agent })
		q.mu.Unlock()
		deferred, skipped := q.expire(x)
		agent := x.e.Agent
		switch o, ok := owed[agent]; {
		case deferred:
			owed[agent] = x
		case x.more:
		case skipped && ok:
			delete(owed, agent)
			o.more = false
			q.end(o, true)
		default:
			delete(owed, agent)
		}
	}
}

// Wait blocks until the expiries seen so far are handled (tests and graceful
// shutdown).
func (q *Quarantines) Wait() {
	q.mu.Lock()
	idle := q.idle
	q.mu.Unlock()
	if idle != nil {
		<-idle
	}
}

// expire is quarantined -> released by expiry, for runtime, hand-made and
// store entries alike: the release is recorded once, as Lift does for a
// manual one, in the decision log and in the audit log the Scan API writes
// (B82). With a store only the replica whose Expire ended it records it. A
// hand-made entry its owner deleted is recorded by each guard that applied
// it, as nothing is left to mark (B343).
//
// deferred reports an end recorded as such only because another end of the
// agent is queued behind it, which is to record the release; skipped, one
// this replica did not end.
func (q *Quarantines) expire(x expiry) (deferred, skipped bool) {
	if x.store != nil {
		ctx, cancel := storeCtx()
		ok, err := x.store.Expire(ctx, x.e.Agent, x.at)
		cancel()
		if err != nil {
			q.failed("expire")
		}
		if !ok {
			return false, true // another replica ended it, it was renewed, or the store failed
		}
	}
	return q.end(x, false), false
}

// end records the end of x: a release when no live entry is left, else the
// end of that one entry. With onlyRelease (a release an earlier end left to
// one that this replica did not record) it records the release, if one is
// due, and nothing else. deferred is as for expire.
func (q *Quarantines) end(x expiry, onlyRelease bool) (deferred bool) {
	reason, detail := x.cause()
	ev := domain.DecisionEvent{Kind: domain.KindReleased, Action: domain.ActionAllow, Control: domain.ControlPolicy, Agent: x.e.Agent}
	action := "agent.release"
	// The agent is released only when no live entry is left (B560): one
	// that still holds it, or one whose holders could not be read, makes
	// this the end of that one entry. An end queued behind this one
	// records the release if it is due.
	held, known := q.holders(x.e.Agent, q.Clock.Now(), func(e domain.Quarantine) bool { return e.By == x.e.By && e.Source == x.e.Source })
	if len(held) > 0 || !known || x.more {
		if onlyRelease {
			return false
		}
		ev.Kind, action = domain.KindQuarantineEnded, "agent.quarantine.end"
		still := "unknown"
		switch {
		case len(held) > 0:
			still = QuarantineActors(held)
		case known:
			still, deferred = "another entry of the agent ending now", true
		}
		reason += "; still held by " + still
		detail["still_held_by"] = still
	}
	ev.Reasons = []string{reason}
	q.record(ev)
	if q.Audit == nil {
		return deferred
	}
	ctx, cancel := storeCtx()
	defer cancel()
	if err := q.Audit.Record(ctx, domain.AuditRecord{Time: q.Clock.Now(), Actor: guardActor, Action: action, Subject: x.e.Agent,
		Detail: detail}); err != nil {
		q.failed("audit")
	}
	return deferred
}

// cause is the reason a release records and its audit detail: the end the
// entry reached, or the resource its owner deleted.
func (x expiry) cause() (string, map[string]string) {
	if x.deleted {
		return "quarantine deleted by its owner (" + x.e.By + ")", map[string]string{"cause": "deleted", "by": x.e.By, "source": x.e.Source}
	}
	until := x.e.Until.UTC().Format(time.RFC3339)
	return "quarantine expired at " + until, map[string]string{"cause": "expired", "until": until, "source": x.e.Source}
}

func (q *Quarantines) failed(op string) {
	if q.OnError != nil {
		q.OnError(op)
	}
}

// record publishes with a deadline: a sink that does not answer holds an API
// call or the expiry worker for storeTimeout at most.
func (q *Quarantines) record(e domain.DecisionEvent) {
	ctx, cancel := storeCtx()
	defer cancel()
	q.Decisions.Record(ctx, e)
}

func live(e domain.Quarantine, now time.Time) bool { return e.Until.IsZero() || now.Before(e.Until) }
