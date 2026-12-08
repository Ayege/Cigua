package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"sync"
	"time"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

// PredicateAuditCheckpoint is the in-toto predicate type of a signed audit
// checkpoint.
const PredicateAuditCheckpoint = "https://cigua.dev/attestation/audit-checkpoint/v1"

// AuditTrail is the tamper-evident audit log (Phase 20.6, threat T120).
// Entries form a SHA-256 hash chain: each entry hashes its sequence number,
// the previous entry's hash and the canonical record. Signed checkpoints
// commit to the chain head, so rewriting history needs the signing key, and
// a WORM store makes deletion impossible within the retention period.
type AuditTrail struct {
	Store  ports.AuditStore
	Signer ports.AttestationSigner // signs and verifies checkpoints
	Clock  ports.Clock
	// Name identifies the log in checkpoint subjects (default "cigua-audit").
	Name string
	// Anchor records every checkpoint in an external transparency log
	// (Rekor). The store must keep receipts (ports.AnchorReceiptStore).
	// With an anchor, every checkpoint must carry a valid receipt.
	Anchor ports.CheckpointAnchor

	mu sync.Mutex // serializes Append within one process
}

func (uc *AuditTrail) name() string {
	if uc.Name == "" {
		return "cigua-audit"
	}
	return uc.Name
}

// EntryHash is the chain hash of one entry.
func EntryHash(seq uint64, prev string, rec domain.AuditRecord) (string, error) {
	b, err := canonicalRecord(rec)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	h.Write([]byte(strconv.FormatUint(seq, 10)))
	h.Write([]byte{0})
	h.Write([]byte(prev))
	h.Write([]byte{0})
	h.Write(b)
	return hex.EncodeToString(h.Sum(nil)), nil
}

// canonicalRecord is the byte form that is hashed: UTC RFC 3339 time and a
// JSON object with sorted keys (encoding/json sorts map keys).
func canonicalRecord(r domain.AuditRecord) ([]byte, error) {
	return json.Marshal(map[string]any{
		"time": r.Time.UTC().Format(time.RFC3339Nano), "actor": r.Actor, "action": r.Action,
		"subject": r.Subject, "detail": r.Detail,
	})
}

// Append adds a record at the end of the chain.
func (uc *AuditTrail) Append(ctx context.Context, rec domain.AuditRecord) (domain.AuditEntry, error) {
	uc.mu.Lock()
	defer uc.mu.Unlock()
	if rec.Time.IsZero() {
		rec.Time = uc.Clock.Now()
	}
	rec.Time = rec.Time.UTC()
	// Actors, subjects and reasons can come from requests: capped before
	// hashing, so the stored bytes are the hashed bytes (B174).
	rec = rec.Capped()
	last, ok, err := uc.Store.Last(ctx)
	if err != nil {
		return domain.AuditEntry{}, err
	}
	e := domain.AuditEntry{Seq: 1, Record: rec}
	if ok {
		e.Seq, e.Prev = last.Seq+1, last.Hash
	}
	if e.Hash, err = EntryHash(e.Seq, e.Prev, rec); err != nil {
		return domain.AuditEntry{}, err
	}
	return e, uc.Store.Append(ctx, e)
}

// Record implements ports.Auditor: Append without the entry.
func (uc *AuditTrail) Record(ctx context.Context, rec domain.AuditRecord) error {
	_, err := uc.Append(ctx, rec)
	return err
}

var _ ports.Auditor = (*AuditTrail)(nil)

// Checkpoint signs the current chain head.
func (uc *AuditTrail) Checkpoint(ctx context.Context) (domain.AuditCheckpoint, error) {
	last, ok, err := uc.Store.Last(ctx)
	if err != nil {
		return domain.AuditCheckpoint{}, err
	}
	if !ok {
		return domain.AuditCheckpoint{}, errors.New("audit log is empty")
	}
	cp := domain.AuditCheckpoint{Seq: last.Seq, Hash: last.Hash, Time: uc.Clock.Now().UTC()}
	env, err := uc.Signer.Sign(ctx, domain.Statement{
		Subjects:      []domain.Subject{{Name: uc.name(), Digest: map[string]string{"sha256": cp.Hash}}},
		PredicateType: PredicateAuditCheckpoint,
		Predicate:     map[string]any{"seq": strconv.FormatUint(cp.Seq, 10), "time": cp.Time.Format(time.RFC3339Nano)},
	})
	if err != nil {
		return domain.AuditCheckpoint{}, err
	}
	if err := uc.Store.AppendCheckpoint(ctx, env); err != nil {
		return domain.AuditCheckpoint{}, err
	}
	return cp, uc.anchor(ctx, env)
}

// anchor records the newest checkpoint in the transparency log.
func (uc *AuditTrail) anchor(ctx context.Context, env domain.Envelope) error {
	if uc.Anchor == nil {
		return nil
	}
	rs, ok := uc.Store.(ports.AnchorReceiptStore)
	if !ok {
		return errors.New("audit: the store cannot keep anchor receipts")
	}
	cps, err := uc.Store.Checkpoints(ctx)
	if err != nil {
		return err
	}
	r, err := uc.Anchor.Anchor(ctx, env)
	if err != nil {
		return fmt.Errorf("audit: checkpoint signed but not anchored: %w", err)
	}
	r.Checkpoint = len(cps)
	return rs.AppendReceipt(ctx, r)
}

// AuditVerification is the result of verifying the log.
type AuditVerification struct {
	Entries     int
	Checkpoints int
	// Covered is the highest sequence number committed by a valid checkpoint.
	// Entries after it are chained but not yet signed.
	Covered uint64
	// Anchored counts checkpoints with a valid transparency-log receipt.
	Anchored int
	Problems []string
}

// OK reports whether the chain and every checkpoint verified.
func (v AuditVerification) OK() bool { return len(v.Problems) == 0 }

// Verify recomputes the chain and checks every checkpoint signature and the
// hash it commits to. A modified, inserted, reordered or deleted entry breaks
// the chain or a checkpoint. Truncation after the last checkpoint is only
// detectable with a WORM store or an external copy of the last checkpoint
// (documented residual risk).
func (uc *AuditTrail) Verify(ctx context.Context) (AuditVerification, error) {
	entries, err := uc.Store.Entries(ctx)
	if err != nil {
		return AuditVerification{}, err
	}
	cps, err := uc.Store.Checkpoints(ctx)
	if err != nil {
		return AuditVerification{}, err
	}
	v := AuditVerification{Entries: len(entries), Checkpoints: len(cps)}
	prev := ""
	for i, e := range entries {
		want := uint64(i) + 1
		if e.Seq != want {
			v.Problems = append(v.Problems, fmt.Sprintf("entry %d has sequence %d (deleted or reordered entries)", want, e.Seq))
		}
		if e.Prev != prev {
			v.Problems = append(v.Problems, fmt.Sprintf("entry %d does not link to the previous entry", want))
		}
		h, err := EntryHash(e.Seq, e.Prev, e.Record)
		if err != nil {
			return v, err
		}
		if h != e.Hash {
			v.Problems = append(v.Problems, fmt.Sprintf("entry %d was modified (hash mismatch)", want))
		}
		prev = e.Hash
	}
	for i, env := range cps {
		st, err := uc.Signer.Verify(ctx, env)
		if err != nil {
			v.Problems = append(v.Problems, fmt.Sprintf("checkpoint %d: %v", i+1, err))
			continue
		}
		if st.PredicateType != PredicateAuditCheckpoint || len(st.Subjects) != 1 {
			v.Problems = append(v.Problems, fmt.Sprintf("checkpoint %d: not an audit checkpoint", i+1))
			continue
		}
		seqStr, _ := st.Predicate["seq"].(string)
		seq, err := strconv.ParseUint(seqStr, 10, 64)
		if err != nil || seq == 0 {
			v.Problems = append(v.Problems, fmt.Sprintf("checkpoint %d: bad sequence %q", i+1, seqStr))
			continue
		}
		if seq > uint64(len(entries)) {
			v.Problems = append(v.Problems, fmt.Sprintf("checkpoint %d commits to entry %d but the log has %d entries (truncated)", i+1, seq, len(entries)))
			continue
		}
		if got := st.Subjects[0].Digest["sha256"]; got != entries[seq-1].Hash {
			v.Problems = append(v.Problems, fmt.Sprintf("checkpoint %d does not match entry %d (history rewritten)", i+1, seq))
			continue
		}
		v.Covered = max(v.Covered, seq)
	}
	return v, uc.verifyAnchors(ctx, cps, &v)
}

// verifyAnchors checks that every checkpoint has a valid receipt.
func (uc *AuditTrail) verifyAnchors(ctx context.Context, cps []domain.Envelope, v *AuditVerification) error {
	if uc.Anchor == nil {
		return nil
	}
	rs, ok := uc.Store.(ports.AnchorReceiptStore)
	if !ok {
		v.Problems = append(v.Problems, "anchoring is configured but the store keeps no receipts")
		return nil
	}
	receipts, err := rs.Receipts(ctx)
	if err != nil {
		return err
	}
	byCheckpoint := map[int]domain.AnchorReceipt{}
	for _, r := range receipts {
		byCheckpoint[r.Checkpoint] = r
	}
	for i, env := range cps {
		r, ok := byCheckpoint[i+1]
		if !ok {
			v.Problems = append(v.Problems, fmt.Sprintf("checkpoint %d is not anchored in the transparency log", i+1))
			continue
		}
		if err := uc.Anchor.VerifyReceipt(ctx, env, r); err != nil {
			v.Problems = append(v.Problems, fmt.Sprintf("checkpoint %d: %v", i+1, err))
			continue
		}
		v.Anchored++
	}
	return nil
}
