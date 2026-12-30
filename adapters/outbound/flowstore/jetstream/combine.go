package jetstream

import (
	"context"
	"fmt"
	"math/rand/v2"
	"sync"
	"time"
)

// One replica never competes with itself for a key. A busy session (an agent
// that sends no session id has one, and every request records into it) would
// otherwise lose compare-and-swap after compare-and-swap and fail.
//
//   - A change (bucketKV.update) made while the key is being written waits,
//     and all that waited are applied to one read and written once.
//   - A store with a loop of its own holds the key (bucketKV.lock) for it.
//
// Replicas still compete with each other: each pauses a random, growing time
// before it reads again (backoff).

// change is one caller's update of a key.
type change struct {
	// apply returns the value to write from the current one (nil: no
	// change) and until when the record is needed (updateUntil). It runs
	// again after a lost compare-and-swap.
	apply func(cur []byte, ok bool) ([]byte, int64, error)
	// before runs before each read of the key, read gets what the store
	// holds (never what another change is about to write) and stored runs
	// after the write, all on the writer, so nothing else this replica does
	// to the key comes between them. Each may be nil.
	before, stored func()
	read           func(cur []byte, ok bool)
	now            int64
	err            error
	done           chan struct{}
}

// keyQueues holds, per key of a bucket, what waits on it.
type keyQueues struct {
	mu      sync.Mutex
	waiting map[string][]*change // a key is here while a writer runs for it
	locks   map[string]*keyMutex // a key is here while someone holds or waits for it
}

type keyMutex struct {
	held  chan struct{}
	users int
}

// submit applies c to key and waits for the result. A caller whose context
// ends before the writer takes its change leaves with nothing written; once
// taken it waits for the write, which the store's timeout bounds.
func (b *bucketKV) submit(ctx context.Context, key string, c *change) error {
	c.done = make(chan struct{})
	q := &b.queues
	q.mu.Lock()
	if q.waiting == nil {
		q.waiting = map[string][]*change{}
	}
	if w, busy := q.waiting[key]; busy {
		q.waiting[key] = append(w, c)
		q.mu.Unlock()
	} else {
		q.waiting[key] = nil
		q.mu.Unlock()
		go b.write(context.WithoutCancel(ctx), key, []*change{c})
	}
	select {
	case <-c.done:
	case <-ctx.Done():
		if b.withdraw(key, c) {
			return ctx.Err()
		}
		<-c.done
	}
	return c.err
}

// withdraw takes c out of key's queue; false when the writer has it.
func (b *bucketKV) withdraw(key string, c *change) bool {
	q := &b.queues
	q.mu.Lock()
	defer q.mu.Unlock()
	for i, w := range q.waiting[key] {
		if w == c {
			q.waiting[key] = append(q.waiting[key][:i:i], q.waiting[key][i+1:]...)
			return true
		}
	}
	return false
}

// write writes batch, then whatever queued on key meanwhile, until nothing
// waits.
func (b *bucketKV) write(ctx context.Context, key string, batch []*change) {
	for len(batch) > 0 {
		b.commit(ctx, key, batch)
		for _, c := range batch {
			close(c.done)
		}
		q := &b.queues
		q.mu.Lock()
		if batch = q.waiting[key]; len(batch) == 0 {
			delete(q.waiting, key)
		} else {
			q.waiting[key] = nil
		}
		q.mu.Unlock()
	}
}

// commit applies every change of batch in turn to one read of key and writes
// the result with compare-and-swap, so a concurrent write of another replica
// is merged, never overwritten. Each change gets its own error; a failed read
// or write fails every change that had none, also one that changed nothing
// because it saw what an earlier one was about to write.
func (b *bucketKV) commit(ctx context.Context, key string, batch []*change) {
	ctx, cancel := context.WithTimeout(ctx, b.timeout)
	defer cancel()
	fail := func(err error) {
		for _, c := range batch {
			if c.err == nil {
				c.err = err
			}
		}
	}
	for attempt := range maxRetries {
		for _, c := range batch {
			c.err = nil
			if c.before != nil {
				c.before()
			}
		}
		cur, rev, ok, err := b.get(ctx, key)
		if err != nil {
			fail(err)
			return
		}
		for _, c := range batch {
			if c.read != nil {
				c.read(cur, ok)
			}
		}
		next, present := cur, ok
		var until, now int64
		dirty := false
		for _, c := range batch {
			v, u, err := c.apply(next, present)
			c.err = err
			if err != nil || v == nil {
				continue
			}
			next, present, dirty = v, true, true
			until, now = max(until, u), max(now, c.now)
		}
		if !dirty {
			return
		}
		var conflict bool
		if until > 0 {
			conflict, err = b.putTTL(ctx, key, next, rev, ok, max(time.Duration(until-now), time.Second))
		} else {
			conflict, err = b.put(ctx, key, next, rev, ok)
		}
		if err != nil {
			fail(err)
			return
		}
		if !conflict {
			for _, c := range batch {
				if c.err == nil && c.stored != nil {
					c.stored()
				}
			}
			return
		}
		if err := backoff(ctx, attempt); err != nil {
			fail(err)
			return
		}
	}
	fail(fmt.Errorf("flow store: key %s: %d concurrent writes in a row", key, maxRetries))
}

// backoff waits after the attempt'th lost compare-and-swap: a random time up
// to a bound that doubles from 100 µs to 20 ms.
func backoff(ctx context.Context, attempt int) error {
	bound := min(100*time.Microsecond<<min(attempt, 10), 20*time.Millisecond)
	t := time.NewTimer(rand.N(bound) + 1) // #nosec G404 -- jitter between replicas
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// lock holds key for this replica until the returned function runs.
func (b *bucketKV) lock(ctx context.Context, key string) (unlock func(), err error) {
	q := &b.queues
	q.mu.Lock()
	if q.locks == nil {
		q.locks = map[string]*keyMutex{}
	}
	m := q.locks[key]
	if m == nil {
		m = &keyMutex{held: make(chan struct{}, 1)}
		q.locks[key] = m
	}
	m.users++
	q.mu.Unlock()
	leave := func() {
		q.mu.Lock()
		defer q.mu.Unlock()
		if m.users--; m.users == 0 {
			delete(q.locks, key)
		}
	}
	select {
	case m.held <- struct{}{}:
		return func() { <-m.held; leave() }, nil
	case <-ctx.Done():
		leave()
		return nil, ctx.Err()
	}
}
