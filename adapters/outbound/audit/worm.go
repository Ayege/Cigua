package audit

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/cigua/cigua/adapters/outbound/attest"
	"github.com/cigua/cigua/core/domain"
	"github.com/cigua/cigua/core/ports"
)

// ObjectStore is the write-once object storage a WORM audit log needs, for
// example S3 Object Lock in compliance mode or an equivalent bucket lock.
// PutIfAbsent must fail if the key exists, and the store must refuse to
// overwrite or delete an object before retainUntil.
type ObjectStore interface {
	PutIfAbsent(ctx context.Context, key string, data []byte, retainUntil time.Time) error
	Get(ctx context.Context, key string) ([]byte, error)
	List(ctx context.Context, prefix string) ([]string, error)
}

// ErrExists is returned by PutIfAbsent when the key is taken.
var ErrExists = errors.New("object already exists")

// WORMStore keeps each entry and checkpoint as its own immutable object, so
// nobody (including Cigua) can rewrite or truncate the log within the
// retention period. Keys sort by sequence number.
type WORMStore struct {
	Objects   ObjectStore
	Prefix    string        // e.g. "cigua-audit/prod/"
	Retention time.Duration // default 400 days
	Clock     ports.Clock
}

var _ ports.AuditStore = (*WORMStore)(nil)

func (w *WORMStore) retainUntil() time.Time {
	r := w.Retention
	if r <= 0 {
		r = 400 * 24 * time.Hour
	}
	return w.Clock.Now().Add(r)
}

func (w *WORMStore) entryKey(seq uint64) string {
	return fmt.Sprintf("%sentries/%020d.json", w.Prefix, seq)
}

// Entries implements ports.AuditStore.
func (w *WORMStore) Entries(ctx context.Context) ([]domain.AuditEntry, error) {
	docs, err := w.objects(ctx, "entries/")
	if err != nil {
		return nil, err
	}
	out := make([]domain.AuditEntry, 0, len(docs))
	for i, b := range docs {
		e, err := UnmarshalEntry(b)
		if err != nil {
			return nil, fmt.Errorf("audit: entry object %d: %w", i+1, err)
		}
		out = append(out, e)
	}
	return out, nil
}

// Last implements ports.AuditStore.
func (w *WORMStore) Last(ctx context.Context) (domain.AuditEntry, bool, error) {
	keys, err := w.Objects.List(ctx, w.Prefix+"entries/")
	if err != nil || len(keys) == 0 {
		return domain.AuditEntry{}, false, err
	}
	sort.Strings(keys)
	b, err := w.Objects.Get(ctx, keys[len(keys)-1])
	if err != nil {
		return domain.AuditEntry{}, false, err
	}
	e, err := UnmarshalEntry(b)
	return e, err == nil, err
}

// Append implements ports.AuditStore. The object key is the sequence
// number, so two writers racing for the same position cannot both win.
func (w *WORMStore) Append(ctx context.Context, e domain.AuditEntry) error {
	if e.Seq > 1 {
		if _, err := w.Objects.Get(ctx, w.entryKey(e.Seq-1)); err != nil {
			return fmt.Errorf("audit: entry %d is not the next entry: %w", e.Seq, err)
		}
	}
	b, err := MarshalEntry(e)
	if err != nil {
		return err
	}
	if err := w.Objects.PutIfAbsent(ctx, w.entryKey(e.Seq), b, w.retainUntil()); err != nil {
		return fmt.Errorf("audit: entry %d: %w", e.Seq, err)
	}
	return nil
}

// AppendCheckpoint implements ports.AuditStore.
func (w *WORMStore) AppendCheckpoint(ctx context.Context, env domain.Envelope) error {
	b, err := attest.MarshalEnvelope(env)
	if err != nil {
		return err
	}
	// Checkpoints are numbered; a writer that loses a race takes the next number.
	for range 3 {
		keys, err := w.Objects.List(ctx, w.Prefix+"checkpoints/")
		if err != nil {
			return err
		}
		key := fmt.Sprintf("%scheckpoints/%020d.json", w.Prefix, len(keys)+1)
		err = w.Objects.PutIfAbsent(ctx, key, b, w.retainUntil())
		if !errors.Is(err, ErrExists) {
			return err
		}
	}
	return errors.New("audit: could not store the checkpoint (concurrent writers)")
}

// Checkpoints implements ports.AuditStore.
func (w *WORMStore) Checkpoints(ctx context.Context) ([]domain.Envelope, error) {
	docs, err := w.objects(ctx, "checkpoints/")
	if err != nil {
		return nil, err
	}
	out := make([]domain.Envelope, 0, len(docs))
	for i, b := range docs {
		e, err := attest.UnmarshalEnvelope(b)
		if err != nil {
			return nil, fmt.Errorf("audit: checkpoint object %d: %w", i+1, err)
		}
		out = append(out, e)
	}
	return out, nil
}

// objects returns every object under Prefix+dir, in key order.
func (w *WORMStore) objects(ctx context.Context, dir string) ([][]byte, error) {
	keys, err := w.Objects.List(ctx, w.Prefix+dir)
	if err != nil {
		return nil, err
	}
	sort.Strings(keys)
	out := make([][]byte, 0, len(keys))
	for _, k := range keys {
		if !strings.HasSuffix(k, ".json") {
			continue
		}
		b, err := w.Objects.Get(ctx, k)
		if err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, nil
}
