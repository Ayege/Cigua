package jetstream

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/ayege/cigua/adapters/outbound/flowstore/flowstoretest"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

func playbookReplica(t *testing.T, bucket string, keys Keys) *PlaybookRuns {
	t.Helper()
	return replica(t, bucket, keys, 0, 0, 0).Playbooks
}

func TestPlaybookRunsContract(t *testing.T) {
	flowstoretest.PlaybookRuns(t, func() (a, b ports.PlaybookRunStore) {
		bucket := freshBucket()
		return playbookReplica(t, bucket, Keys{Current: key1}), playbookReplica(t, bucket, Keys{Current: key1})
	})
}

const (
	pbWindow = time.Hour
	pbAgent  = "spiffe://x/a"
)

// B500: during a key rotation an agent acted on under the previous key is
// not acted on again, and the runs under it count toward the limit; after
// the grace window only the current key counts.
func TestPlaybookRunsKeyRotation(t *testing.T) {
	ctx := context.Background()
	bucket := freshBucket()
	before := playbookReplica(t, bucket, Keys{Current: key1})
	during := playbookReplica(t, bucket, Keys{Current: key2, Previous: key1})
	after := playbookReplica(t, bucket, Keys{Current: key2})
	admit := func(s *PlaybookRuns, agent string, at time.Time) domain.PlaybookAdmission {
		t.Helper()
		got, err := s.Admit(ctx, "p", agent, at, pbWindow, 2)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	if admit(before, pbAgent, t0) != domain.AdmitRun || admit(before, "spiffe://x/b", t0) != domain.AdmitRun {
		t.Fatal("the first two triggers must run")
	}
	if got := admit(during, pbAgent, t0.Add(time.Minute)); got != domain.AdmitSkip {
		t.Fatalf("an agent acted on under the previous key: %v, want skip", got)
	}
	if got := admit(during, "spiffe://x/c", t0.Add(time.Minute)); got != domain.AdmitLimited {
		t.Fatalf("a third run over the previous key's two: %v, want limited", got)
	}
	// The record the rotation grace window leaves does not reset the limit,
	// and a retry does not count the previous key's runs twice.
	if got := admit(during, "spiffe://x/d", t0.Add(2*time.Minute)); got != domain.AdmitLimited {
		t.Fatalf("a fourth trigger: %v, want limited", got)
	}
	if got := admit(after, "spiffe://x/e", t0.Add(pbWindow+time.Minute)); got != domain.AdmitRun {
		t.Fatalf("after the window: %v, want run", got)
	}
}

// ADR-0041 amendment 3: a record this replica wrote that is gone while it
// should be live is lost state, and the limit fails closed instead of
// starting from zero; a record written without the deployment's key too.
func TestPlaybookRunsFailClosed(t *testing.T) {
	ctx := context.Background()
	t.Run("a deleted record", func(t *testing.T) {
		bucket := freshBucket()
		a := playbookReplica(t, bucket, Keys{Current: key1})
		if _, err := a.Admit(ctx, "p", pbAgent, t0, pbWindow, 1); err != nil {
			t.Fatal(err)
		}
		if err := rawKV(t, bucket+"-playbooks").Delete(ctx, playbookKey(key1, "p")); err != nil {
			t.Fatal(err)
		}
		if _, err := a.Admit(ctx, "p", "spiffe://x/b", t0.Add(time.Minute), pbWindow, 1); !errors.Is(err, ErrStateLost) {
			t.Fatalf("a limit whose record was deleted: %v, want ErrStateLost", err)
		}
	})
	t.Run("a forged record", func(t *testing.T) {
		bucket := freshBucket()
		a := playbookReplica(t, bucket, Keys{Current: key1})
		if _, err := rawKV(t, bucket+"-playbooks").Put(ctx, playbookKey(key1, "p"), []byte(`{"runs":[]}`)); err != nil {
			t.Fatal(err)
		}
		if _, err := a.Admit(ctx, "p", pbAgent, t0, pbWindow, 1); !errors.Is(err, ErrTampered) {
			t.Fatalf("a record without the key's MAC: %v, want ErrTampered", err)
		}
	})
	t.Run("a window past the bucket's TTL", func(t *testing.T) {
		a := playbookReplica(t, freshBucket(), Keys{Current: key1})
		if _, err := a.Admit(ctx, "p", pbAgent, t0, domain.MaxPlaybookWindow+time.Second, 1); err == nil {
			t.Fatal("a window longer than the bucket keeps its records was accepted")
		}
	})
}

// The record holds a bounded number of agents: past it a new agent is
// dropped, one whose window ended makes room, and no agent can fill the
// record with entries that never expire.
func TestPlaybookRunsAgentBound(t *testing.T) {
	ctx := context.Background()
	a := playbookReplica(t, freshBucket(), Keys{Current: key1})
	a.maxSeen = 2
	for _, agent := range []string{"spiffe://x/1", "spiffe://x/2"} {
		if got, err := a.Admit(ctx, "p", agent, t0, pbWindow, 100); err != nil || got != domain.AdmitRun {
			t.Fatalf("%s: %v %v", agent, got, err)
		}
	}
	if got, err := a.Admit(ctx, "p", "spiffe://x/3", t0.Add(time.Minute), pbWindow, 100); err != nil || got != domain.AdmitDropped {
		t.Fatalf("an agent past the bound: %v %v, want dropped", got, err)
	}
	if got, err := a.Admit(ctx, "p", "spiffe://x/3", t0.Add(pbWindow+time.Minute), pbWindow, 100); err != nil || got != domain.AdmitRun {
		t.Fatalf("after the window made room: %v %v, want run", got, err)
	}
}

// The default bound fits the server's message size.
func TestPlaybookRunsBoundFitsTheMessageSize(t *testing.T) {
	if n := newPlaybookRuns(nil, Keys{}, 1<<20).maxSeen; n != domain.MaxPlaybookSeen {
		t.Fatalf("bound at 1 MiB = %d, want %d", n, domain.MaxPlaybookSeen)
	}
	if n := newPlaybookRuns(nil, Keys{}, 64<<10).maxSeen; n*playbookEntryLen+playbookRoom+tagLen > 64<<10 || n < 1 {
		t.Fatalf("bound at 64 KiB = %d: a full record does not fit", n)
	}
}

// Each replica stamps runs with its own clock. A replica whose clock is
// behind does not end the record before the entries a replica ahead of it
// wrote: the agent acted on is still skipped within its window.
func TestPlaybookRunsClockSkew(t *testing.T) {
	ctx := context.Background()
	bucket := freshBucket()
	ahead, behind := playbookReplica(t, bucket, Keys{Current: key1}), playbookReplica(t, bucket, Keys{Current: key1})
	const skew = 10 * time.Minute
	if got, err := ahead.Admit(ctx, "p", pbAgent, t0.Add(skew), pbWindow, 5); err != nil || got != domain.AdmitRun {
		t.Fatalf("first trigger: %v %v", got, err)
	}
	if got, err := behind.Admit(ctx, "p", "spiffe://x/b", t0, pbWindow, 5); err != nil || got != domain.AdmitRun {
		t.Fatalf("a trigger on the replica behind: %v %v", got, err)
	}
	if got, err := ahead.Admit(ctx, "p", pbAgent, t0.Add(pbWindow+skew/2), pbWindow, 5); err != nil || got != domain.AdmitSkip {
		t.Fatalf("an agent within its window after a write by the replica behind: %v %v, want skip", got, err)
	}
}
