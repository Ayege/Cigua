package jetstream

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/ayege/cigua/adapters/outbound/flowstore/flowstoretest"
	"github.com/ayege/cigua/core/ports"
)

func markReplica(t *testing.T, bucket string, keys Keys) *PolicyMarks {
	t.Helper()
	return replica(t, bucket, keys, 0, 0, 0).Policy
}

func TestPolicyMarksContract(t *testing.T) {
	flowstoretest.PolicyMarks(t, func() (a, b ports.PolicyMarkStore) {
		bucket := freshBucket()
		return markReplica(t, bucket, Keys{Current: key1}), markReplica(t, bucket, Keys{Current: key1})
	})
}

const markDir = "/etc/cigua/policy"

// B480: a pod that starts after the others reads their mark from the
// bucket; a mark kept under the previous key still counts during a rotation
// and moves to the current key with the next raise.
func TestPolicyMarksKeyRotation(t *testing.T) {
	ctx := context.Background()
	bucket := freshBucket()
	before := markReplica(t, bucket, Keys{Current: key1})
	during := markReplica(t, bucket, Keys{Current: key2, Previous: key1})
	after := markReplica(t, bucket, Keys{Current: key2})
	if _, err := before.Raise(ctx, markDir, t0.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if got, err := during.Marks(ctx, []string{markDir}); err != nil || !got[markDir].Equal(t0.Add(time.Hour)) {
		t.Fatalf("during the rotation: %v %v, want the mark under the previous key", got, err)
	}
	if got, err := during.Raise(ctx, markDir, t0); err != nil || !got.Equal(t0.Add(time.Hour)) {
		t.Fatalf("an older raise during the rotation: %v %v, want the earlier mark kept", got, err)
	}
	if got, err := after.Marks(ctx, []string{markDir}); err != nil || !got[markDir].Equal(t0.Add(time.Hour)) {
		t.Fatalf("after the rotation, the raise moved the mark to the current key: %v %v", got, err)
	}
}

// Fail closed (ADR-0041 amendment 3): a mark that the store lost or that was
// written without the deployment's key is an error, never "no mark".
func TestPolicyMarksFailClosed(t *testing.T) {
	ctx := context.Background()
	t.Run("a record without the key", func(t *testing.T) {
		bucket := freshBucket()
		s := markReplica(t, bucket, Keys{Current: key1})
		// Whoever can write to NATS but has no key tries to plant a mark.
		if _, err := rawKV(t, bucket+"-policy").Put(ctx, policyMarkKey(key1, markDir), []byte(`{"signed_at":"2000-01-01T00:00:00Z"}`)); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Marks(ctx, []string{markDir}); !errors.Is(err, ErrTampered) {
			t.Fatalf("Marks over a forged record: %v, want ErrTampered", err)
		}
		if _, err := s.Raise(ctx, markDir, t0); !errors.Is(err, ErrTampered) {
			t.Fatalf("Raise over a forged record: %v, want ErrTampered", err)
		}
	})
	t.Run("an older record replayed", func(t *testing.T) {
		bucket := freshBucket()
		a := markReplica(t, bucket, Keys{Current: key1})
		kv := rawKV(t, bucket+"-policy")
		if _, err := a.Raise(ctx, markDir, t0); err != nil {
			t.Fatal(err)
		}
		old, err := kv.Get(ctx, policyMarkKey(key1, markDir))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := a.Raise(ctx, markDir, t0.Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		// A genuine, older record put back: the mark would be lowered.
		if _, err := kv.Put(ctx, policyMarkKey(key1, markDir), old.Value()); err != nil {
			t.Fatal(err)
		}
		if _, err := a.Marks(ctx, []string{markDir}); !errors.Is(err, ErrStateLost) {
			t.Fatalf("Marks over a replayed older record: %v, want ErrStateLost", err)
		}
	})
	t.Run("a deleted record", func(t *testing.T) {
		bucket := freshBucket()
		a := markReplica(t, bucket, Keys{Current: key1})
		if _, err := a.Raise(ctx, markDir, t0); err != nil {
			t.Fatal(err)
		}
		if err := rawKV(t, bucket+"-policy").Delete(ctx, policyMarkKey(key1, markDir)); err != nil {
			t.Fatal(err)
		}
		if _, err := a.Marks(ctx, []string{markDir}); !errors.Is(err, ErrStateLost) {
			t.Fatalf("Marks of a deleted record: %v, want ErrStateLost", err)
		}
		if _, err := a.Raise(ctx, markDir, t0.Add(time.Hour)); !errors.Is(err, ErrStateLost) {
			t.Fatalf("Raise over a deleted record: %v, want ErrStateLost", err)
		}
	})
}
