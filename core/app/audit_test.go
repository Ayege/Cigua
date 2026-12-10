package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports/fakes"
)

// stmtSigner keeps the statement in the payload so Verify returns it; the
// real DSSE signer is tested in adapters/outbound/attest.
type stmtSigner struct{ key string }

func (s stmtSigner) Sign(_ context.Context, st domain.Statement) (domain.Envelope, error) {
	b, _ := json.Marshal(st)
	return domain.Envelope{Payload: b, Signatures: []domain.Signature{{KeyID: s.key, Sig: []byte("sig")}}}, nil
}

func (s stmtSigner) Verify(_ context.Context, e domain.Envelope) (domain.Statement, error) {
	if len(e.Signatures) == 0 || e.Signatures[0].KeyID != s.key {
		return domain.Statement{}, errors.New("untrusted signature")
	}
	var st domain.Statement
	return st, json.Unmarshal(e.Payload, &st)
}

func newTrail(t *testing.T) (*AuditTrail, *fakes.AuditStore) {
	t.Helper()
	st := &fakes.AuditStore{}
	tr := &AuditTrail{Store: st, Signer: stmtSigner{"k"}, Clock: fakes.Clock{T: t0}}
	for _, a := range []string{"approve", "deny", "approve"} {
		if _, err := tr.Append(context.Background(), domain.AuditRecord{Actor: "alice", Action: a, Subject: "refund", Detail: map[string]string{"amount": "5"}}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := tr.Checkpoint(context.Background()); err != nil {
		t.Fatal(err)
	}
	return tr, st
}

func TestAuditTrailVerifies(t *testing.T) {
	tr, _ := newTrail(t)
	v, err := tr.Verify(context.Background())
	if err != nil || !v.OK() || v.Entries != 3 || v.Covered != 3 {
		t.Fatalf("clean log: %+v %v", v, err)
	}
}

func TestAuditTrailDetectsTampering(t *testing.T) {
	cases := map[string]func(*fakes.AuditStore){
		"modified record": func(s *fakes.AuditStore) {
			s.Tamper(1, func(e *domain.AuditEntry) { e.Record.Action = "approve" })
		},
		"modified record with its own hash recomputed": func(s *fakes.AuditStore) {
			s.Tamper(1, func(e *domain.AuditEntry) {
				e.Record.Actor = "mallory"
				e.Hash, _ = EntryHash(e.Seq, e.Prev, e.Record)
			})
		},
		"whole chain rewritten after the change": func(s *fakes.AuditStore) {
			prev := ""
			for i := range 3 {
				s.Tamper(i, func(e *domain.AuditEntry) {
					if i == 0 {
						e.Record.Actor = "mallory"
					}
					e.Prev = prev
					e.Hash, _ = EntryHash(e.Seq, e.Prev, e.Record)
					prev = e.Hash
				})
			}
		},
		"sequence changed": func(s *fakes.AuditStore) {
			s.Tamper(2, func(e *domain.AuditEntry) { e.Seq = 7 })
		},
	}
	for name, tamper := range cases {
		t.Run(name, func(t *testing.T) {
			tr, st := newTrail(t)
			tamper(st)
			v, err := tr.Verify(context.Background())
			if err != nil || v.OK() {
				t.Fatalf("tampering not detected: %+v %v", v, err)
			}
		})
	}
}

func TestAuditCheckpointNeedsTrustedKey(t *testing.T) {
	tr, st := newTrail(t)
	tr.Signer = stmtSigner{"other"}
	v, _ := tr.Verify(context.Background())
	if v.OK() || !strings.Contains(strings.Join(v.Problems, ";"), "untrusted") {
		t.Fatalf("checkpoint signed by an untrusted key must fail: %+v", v)
	}
	_ = st
}

func TestAuditStoreRefusesOutOfOrderEntries(t *testing.T) {
	st := &fakes.AuditStore{}
	if err := st.Append(context.Background(), domain.AuditEntry{Seq: 2}); err == nil {
		t.Fatal("append-only store must refuse a gap in sequence numbers")
	}
	tr := &AuditTrail{Store: st, Signer: stmtSigner{"k"}, Clock: fakes.Clock{T: t0}}
	if _, err := tr.Checkpoint(context.Background()); err == nil {
		t.Fatal("checkpoint of an empty log must fail")
	}
}

// receiptStore is an audit store that keeps anchor receipts.
type receiptStore struct {
	fakes.AuditStore
	receipts []domain.AnchorReceipt
}

func (s *receiptStore) AppendReceipt(_ context.Context, r domain.AnchorReceipt) error {
	s.receipts = append(s.receipts, r)
	return nil
}

func (s *receiptStore) Receipts(context.Context) ([]domain.AnchorReceipt, error) {
	return s.receipts, nil
}

// transparencyLog records the digest of each checkpoint it anchors; a
// receipt verifies only for the checkpoint whose digest it carries.
type transparencyLog struct{ down bool }

func (l *transparencyLog) Anchor(_ context.Context, env domain.Envelope) (domain.AnchorReceipt, error) {
	if l.down {
		return domain.AnchorReceipt{}, errors.New("log unreachable")
	}
	return domain.AnchorReceipt{Digest: envDigest(env), Log: "https://rekor.example"}, nil
}

func (l *transparencyLog) VerifyReceipt(_ context.Context, env domain.Envelope, r domain.AnchorReceipt) error {
	if r.Digest != envDigest(env) {
		return errors.New("receipt records another checkpoint")
	}
	return nil
}

func envDigest(env domain.Envelope) string {
	sum := sha256.Sum256(env.Payload)
	return hex.EncodeToString(sum[:])
}

// anchoredTrail is a log of two entries, each followed by an anchored
// checkpoint.
func anchoredTrail(t *testing.T) (*AuditTrail, *receiptStore, *transparencyLog) {
	t.Helper()
	st, tl := &receiptStore{}, &transparencyLog{}
	tr := &AuditTrail{Store: st, Signer: stmtSigner{"k"}, Clock: fakes.Clock{T: t0}, Anchor: tl}
	for _, a := range []string{"approve", "deny"} {
		if err := tr.Record(context.Background(), domain.AuditRecord{Actor: "alice", Action: a, Subject: "refund"}); err != nil {
			t.Fatal(err)
		}
		if _, err := tr.Checkpoint(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	return tr, st, tl
}

// TestAuditCheckpointsAreAnchored (T120): with an anchor, each checkpoint
// is recorded in the transparency log and its receipt is kept under the
// checkpoint's position; Verify counts the valid receipts.
func TestAuditCheckpointsAreAnchored(t *testing.T) {
	tr, st, _ := anchoredTrail(t)
	if len(st.receipts) != 2 || st.receipts[0].Checkpoint != 1 || st.receipts[1].Checkpoint != 2 {
		t.Fatalf("receipts: %+v", st.receipts)
	}
	v, err := tr.Verify(context.Background())
	if err != nil || !v.OK() || v.Anchored != 2 || v.Covered != 2 {
		t.Fatalf("anchored log: %+v %v", v, err)
	}
}

// TestAuditAnchorProblemsFailVerification (T120): a checkpoint the
// transparency log does not vouch for fails verification, whether its
// receipt is missing, records another checkpoint, was never written because
// the log was down, or cannot be kept by the store at all.
func TestAuditAnchorProblemsFailVerification(t *testing.T) {
	cases := []struct {
		name   string
		breaks func(t *testing.T, tr *AuditTrail, st *receiptStore, tl *transparencyLog)
		want   string
	}{
		{"receipt deleted", func(_ *testing.T, _ *AuditTrail, st *receiptStore, _ *transparencyLog) {
			st.receipts = st.receipts[:1]
		}, "checkpoint 2 is not anchored in the transparency log"},
		{"receipts swapped", func(_ *testing.T, _ *AuditTrail, st *receiptStore, _ *transparencyLog) {
			st.receipts[0].Digest, st.receipts[1].Digest = st.receipts[1].Digest, st.receipts[0].Digest
		}, "checkpoint 1: receipt records another checkpoint"},
		{"log down at checkpoint", func(t *testing.T, tr *AuditTrail, _ *receiptStore, tl *transparencyLog) {
			tl.down = true
			if _, err := tr.Checkpoint(context.Background()); err == nil || !strings.Contains(err.Error(), "signed but not anchored") {
				t.Fatalf("checkpoint with the log down: %v", err)
			}
			tl.down = false
		}, "checkpoint 3 is not anchored in the transparency log"},
		{"store keeps no receipts", func(_ *testing.T, tr *AuditTrail, st *receiptStore, _ *transparencyLog) {
			tr.Store = &st.AuditStore
		}, "anchoring is configured but the store keeps no receipts"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tr, st, tl := anchoredTrail(t)
			tc.breaks(t, tr, st, tl)
			v, err := tr.Verify(context.Background())
			if err != nil || v.OK() || !slices.Contains(v.Problems, tc.want) {
				t.Fatalf("want problem %q, got %+v %v", tc.want, v, err)
			}
		})
	}
}

// TestAuditCheckpointNeedsReceiptStore: an anchor with a store that cannot
// keep receipts is refused at checkpoint time, not discovered at audit.
func TestAuditCheckpointNeedsReceiptStore(t *testing.T) {
	tr := &AuditTrail{Store: &fakes.AuditStore{}, Signer: stmtSigner{"k"}, Clock: fakes.Clock{T: t0}, Anchor: &transparencyLog{}}
	if err := tr.Record(context.Background(), domain.AuditRecord{Actor: "alice", Action: "approve", Subject: "refund"}); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.Checkpoint(context.Background()); err == nil || !strings.Contains(err.Error(), "cannot keep anchor receipts") {
		t.Fatalf("checkpoint without a receipt store: %v", err)
	}
}
