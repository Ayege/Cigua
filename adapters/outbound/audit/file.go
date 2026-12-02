// Package audit holds ports.AuditStore adapters for the tamper-evident audit
// log (Phase 20.6, threat T120): a local file store and a WORM object-store
// store. The hash chain and checkpoint signatures are computed and verified
// by core/app.AuditTrail; stores only keep entries in order.
package audit

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/thureon/thureon/adapters/outbound/attest"
	"github.com/thureon/thureon/core/domain"
	"github.com/thureon/thureon/core/ports"
)

// File names inside a log directory.
const (
	EntriesFile     = "entries.jsonl"
	CheckpointsFile = "checkpoints.jsonl"
)

// FileStore keeps the log in a directory as JSON lines, opened append-only.
// One process should write a log at a time (the mutex serializes writers in
// this process; a second writer is detected by the sequence check).
type FileStore struct {
	Dir string

	mu   sync.Mutex
	last *domain.AuditEntry
	size int64
}

var _ ports.AuditStore = (*FileStore)(nil)

type entryJSON struct {
	Seq    uint64     `json:"seq"`
	Prev   string     `json:"prev"`
	Hash   string     `json:"hash"`
	Record recordJSON `json:"record"`
}

type recordJSON struct {
	Time    time.Time         `json:"time"`
	Actor   string            `json:"actor"`
	Action  string            `json:"action"`
	Subject string            `json:"subject"`
	Detail  map[string]string `json:"detail,omitempty"`
}

func toJSON(e domain.AuditEntry) entryJSON {
	r := e.Record
	return entryJSON{Seq: e.Seq, Prev: e.Prev, Hash: e.Hash, Record: recordJSON{Time: r.Time.UTC(), Actor: r.Actor, Action: r.Action, Subject: r.Subject, Detail: r.Detail}}
}

func fromJSON(j entryJSON) domain.AuditEntry {
	r := j.Record
	return domain.AuditEntry{Seq: j.Seq, Prev: j.Prev, Hash: j.Hash, Record: domain.AuditRecord{Time: r.Time.UTC(), Actor: r.Actor, Action: r.Action, Subject: r.Subject, Detail: r.Detail}}
}

// MarshalEntry renders one entry as a JSON line (no trailing newline).
func MarshalEntry(e domain.AuditEntry) ([]byte, error) { return json.Marshal(toJSON(e)) }

// UnmarshalEntry parses one JSON line.
func UnmarshalEntry(b []byte) (domain.AuditEntry, error) {
	var j entryJSON
	if err := json.Unmarshal(b, &j); err != nil {
		return domain.AuditEntry{}, err
	}
	return fromJSON(j), nil
}

func (s *FileStore) path(name string) string { return filepath.Join(s.Dir, name) }

func readLines(p string) ([][]byte, error) {
	b, err := os.ReadFile(p) // #nosec G304 -- operator-provided audit directory
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out [][]byte
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 64<<10), 16<<20)
	for sc.Scan() {
		if l := bytes.TrimSpace(sc.Bytes()); len(l) > 0 {
			out = append(out, append([]byte(nil), l...))
		}
	}
	return out, sc.Err()
}

func appendLine(p string, line []byte) error {
	f, err := os.OpenFile(p, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600) // #nosec G304 -- operator-provided audit directory
	if err != nil {
		return err
	}
	if _, err := f.Write(append(line, '\n')); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// Entries implements ports.AuditStore.
func (s *FileStore) Entries(context.Context) ([]domain.AuditEntry, error) {
	lines, err := readLines(s.path(EntriesFile))
	if err != nil {
		return nil, err
	}
	out := make([]domain.AuditEntry, 0, len(lines))
	for i, l := range lines {
		e, err := UnmarshalEntry(l)
		if err != nil {
			return nil, fmt.Errorf("audit: line %d of %s: %w", i+1, EntriesFile, err)
		}
		out = append(out, e)
	}
	return out, nil
}

// Last implements ports.AuditStore.
func (s *FileStore) Last(ctx context.Context) (domain.AuditEntry, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastLocked(ctx)
}

func (s *FileStore) lastLocked(ctx context.Context) (domain.AuditEntry, bool, error) {
	st, err := os.Stat(s.path(EntriesFile))
	if os.IsNotExist(err) {
		return domain.AuditEntry{}, false, nil
	}
	if err != nil {
		return domain.AuditEntry{}, false, err
	}
	if s.last != nil && st.Size() == s.size {
		return *s.last, true, nil
	}
	es, err := s.Entries(ctx)
	if err != nil || len(es) == 0 {
		return domain.AuditEntry{}, false, err
	}
	last := es[len(es)-1]
	s.last, s.size = &last, st.Size()
	return last, true, nil
}

// Append implements ports.AuditStore: it refuses an entry that is not the
// next in sequence.
func (s *FileStore) Append(ctx context.Context, e domain.AuditEntry) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return err
	}
	last, ok, err := s.lastLocked(ctx)
	if err != nil {
		return err
	}
	want := uint64(1)
	if ok {
		want = last.Seq + 1
	}
	if e.Seq != want {
		return fmt.Errorf("audit: entry %d is not the next entry (%d)", e.Seq, want)
	}
	b, err := MarshalEntry(e)
	if err != nil {
		return err
	}
	if err := appendLine(s.path(EntriesFile), b); err != nil {
		return err
	}
	if st, err := os.Stat(s.path(EntriesFile)); err == nil {
		s.last, s.size = &e, st.Size()
	}
	return nil
}

// AppendCheckpoint implements ports.AuditStore.
func (s *FileStore) AppendCheckpoint(_ context.Context, env domain.Envelope) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return err
	}
	b, err := attest.MarshalEnvelope(env)
	if err != nil {
		return err
	}
	var c bytes.Buffer
	if err := json.Compact(&c, b); err != nil {
		return err
	}
	return appendLine(s.path(CheckpointsFile), c.Bytes())
}

// Checkpoints implements ports.AuditStore.
func (s *FileStore) Checkpoints(context.Context) ([]domain.Envelope, error) {
	lines, err := readLines(s.path(CheckpointsFile))
	if err != nil {
		return nil, err
	}
	out := make([]domain.Envelope, 0, len(lines))
	for i, l := range lines {
		e, err := attest.UnmarshalEnvelope(l)
		if err != nil {
			return nil, fmt.Errorf("audit: line %d of %s: %w", i+1, CheckpointsFile, err)
		}
		out = append(out, e)
	}
	return out, nil
}
