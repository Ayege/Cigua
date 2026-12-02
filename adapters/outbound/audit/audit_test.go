package audit

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/thureon/thureon/adapters/outbound/attest"
	"github.com/thureon/thureon/core/app"
	"github.com/thureon/thureon/core/domain"
	"github.com/thureon/thureon/core/ports"
	"github.com/thureon/thureon/core/ports/fakes"
)

func signer(t *testing.T) *attest.Signer {
	t.Helper()
	priv, _, err := attest.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	k, err := attest.ParsePrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return &attest.Signer{Private: k}
}

func fill(t *testing.T, st ports.AuditStore, s *attest.Signer) *app.AuditTrail {
	t.Helper()
	tr := &app.AuditTrail{Store: st, Signer: s, Clock: fakes.Clock{T: time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)}}
	ctx := context.Background()
	for i, a := range []string{"approve", "deny", "approve", "policy-change"} {
		if _, err := tr.Append(ctx, domain.AuditRecord{Actor: "alice", Action: a, Subject: "refund-" + string(rune('a'+i)), Detail: map[string]string{"amount": "5"}}); err != nil {
			t.Fatal(err)
		}
		if i == 1 {
			if _, err := tr.Checkpoint(ctx); err != nil {
				t.Fatal(err)
			}
		}
	}
	if _, err := tr.Checkpoint(ctx); err != nil {
		t.Fatal(err)
	}
	return tr
}

func TestFileStoreChainAndCheckpoints(t *testing.T) {
	dir := t.TempDir()
	s := signer(t)
	tr := fill(t, &FileStore{Dir: dir}, s)
	v, err := tr.Verify(context.Background())
	if err != nil || !v.OK() || v.Entries != 4 || v.Checkpoints != 2 || v.Covered != 4 {
		t.Fatalf("%+v %v", v, err)
	}
	// A new process (new store) continues the same chain.
	tr2 := &app.AuditTrail{Store: &FileStore{Dir: dir}, Signer: s, Clock: tr.Clock}
	e, err := tr2.Append(context.Background(), domain.AuditRecord{Actor: "bob", Action: "approve"})
	if err != nil || e.Seq != 5 {
		t.Fatalf("continue chain: %+v %v", e, err)
	}
	if st, _ := os.Stat(filepath.Join(dir, EntriesFile)); st.Mode().Perm() != 0o600 {
		t.Fatalf("log file mode %v, want 0600", st.Mode().Perm())
	}
}

// T120: modifying one record on disk is detected.
func TestFileStoreDetectsATamperedRecord(t *testing.T) {
	dir := t.TempDir()
	s := signer(t)
	fill(t, &FileStore{Dir: dir}, s)
	p := filepath.Join(dir, EntriesFile)
	b, _ := os.ReadFile(p)
	b = bytes.Replace(b, []byte(`"action":"deny"`), []byte(`"action":"approve"`), 1)
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	tr := &app.AuditTrail{Store: &FileStore{Dir: dir}, Signer: s, Clock: fakes.Clock{T: time.Now()}}
	v, err := tr.Verify(context.Background())
	if err != nil || v.OK() || !strings.Contains(strings.Join(v.Problems, ";"), "entry 2 was modified") {
		t.Fatalf("tamper not detected: %+v %v", v, err)
	}
}

func TestFileStoreDetectsDeletionAndForeignKey(t *testing.T) {
	dir := t.TempDir()
	s := signer(t)
	fill(t, &FileStore{Dir: dir}, s)
	p := filepath.Join(dir, EntriesFile)
	b, _ := os.ReadFile(p)
	lines := strings.SplitAfter(string(b), "\n")
	if err := os.WriteFile(p, []byte(lines[0]+lines[2]+lines[3]), 0o600); err != nil { // drop entry 2
		t.Fatal(err)
	}
	tr := &app.AuditTrail{Store: &FileStore{Dir: dir}, Signer: s, Clock: fakes.Clock{T: time.Now()}}
	if v, _ := tr.Verify(context.Background()); v.OK() {
		t.Fatal("a deleted entry must be detected")
	}
	other := &app.AuditTrail{Store: &FileStore{Dir: t.TempDir()}, Signer: signer(t), Clock: fakes.Clock{T: time.Now()}}
	fill(t, other.Store, other.Signer.(*attest.Signer))
	other.Signer = s // verify with a key that did not sign
	if v, _ := other.Verify(context.Background()); v.OK() {
		t.Fatal("checkpoints signed by an untrusted key must fail")
	}
}

func TestFileStoreRefusesOutOfOrder(t *testing.T) {
	st := &FileStore{Dir: t.TempDir()}
	if err := st.Append(context.Background(), domain.AuditEntry{Seq: 3}); err == nil {
		t.Fatal("append-only store must refuse a gap")
	}
}

// memObjects is an in-memory WORM bucket: no overwrite, no delete.
type memObjects struct {
	mu sync.Mutex
	m  map[string][]byte
}

func (o *memObjects) PutIfAbsent(_ context.Context, k string, d []byte, _ time.Time) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.m == nil {
		o.m = map[string][]byte{}
	}
	if _, ok := o.m[k]; ok {
		return ErrExists
	}
	o.m[k] = append([]byte(nil), d...)
	return nil
}

func (o *memObjects) Get(_ context.Context, k string) ([]byte, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	b, ok := o.m[k]
	if !ok {
		return nil, os.ErrNotExist
	}
	return b, nil
}

func (o *memObjects) List(_ context.Context, p string) ([]string, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	var out []string
	for k := range o.m {
		if strings.HasPrefix(k, p) {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out, nil
}

func TestWORMStore(t *testing.T) {
	objs := &memObjects{}
	clock := fakes.Clock{T: time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)}
	ws := &WORMStore{Objects: objs, Prefix: "audit/", Clock: clock}
	s := signer(t)
	tr := fill(t, ws, s)
	if v, err := tr.Verify(context.Background()); err != nil || !v.OK() || v.Entries != 4 {
		t.Fatalf("%+v %v", v, err)
	}
	// A second writer racing for an existing position loses.
	if err := ws.Append(context.Background(), domain.AuditEntry{Seq: 4, Hash: "x"}); err == nil {
		t.Fatal("WORM store must refuse to overwrite an entry")
	}
	if err := ws.Append(context.Background(), domain.AuditEntry{Seq: 9}); err == nil {
		t.Fatal("WORM store must refuse a gap")
	}
}
