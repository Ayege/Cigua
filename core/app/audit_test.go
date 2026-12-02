package app

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/thureon/thureon/core/domain"
	"github.com/thureon/thureon/core/ports/fakes"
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
