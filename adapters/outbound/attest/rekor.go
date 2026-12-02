package attest

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/cigua/cigua/core/domain"
	"github.com/cigua/cigua/core/ports"
)

// Rekor anchors signed audit checkpoints in a Rekor transparency log
// (Sigstore, an OpenSSF project allowed in the core) as hashedrekord
// entries: the recorded hash is SHA-256 of the checkpoint's DSSE
// pre-authentication encoding, signed by the audit key. Receipts verify
// offline: the RFC 6962 inclusion proof and, with RekorKey, the signed entry
// timestamp. Standard library HTTP only.
type Rekor struct {
	URL string // e.g. https://rekor.sigstore.dev or a private instance
	// Signer is the public key that signs the audit checkpoints.
	Signer *ecdsa.PublicKey
	// RekorKey verifies signed entry timestamps (recommended).
	RekorKey *ecdsa.PublicKey
	HTTP     *http.Client
}

var _ ports.CheckpointAnchor = (*Rekor)(nil)

// rekorEntry is a Rekor LogEntryAnon.
type rekorEntry struct {
	Body           string `json:"body"`
	IntegratedTime int64  `json:"integratedTime"`
	LogID          string `json:"logID"`
	LogIndex       int64  `json:"logIndex"`
	Verification   struct {
		InclusionProof *struct {
			Hashes   []string `json:"hashes"`
			LogIndex int64    `json:"logIndex"`
			RootHash string   `json:"rootHash"`
			TreeSize int64    `json:"treeSize"`
		} `json:"inclusionProof"`
		SignedEntryTimestamp string `json:"signedEntryTimestamp"`
	} `json:"verification"`
}

func (r *Rekor) client() *http.Client {
	if r.HTTP != nil {
		return r.HTTP
	}
	return &http.Client{Timeout: 15 * time.Second}
}

// checkpointDigest is the hex SHA-256 of the envelope's PAE.
func checkpointDigest(env domain.Envelope) string {
	h := sha256.Sum256(PAE(env.PayloadType, env.Payload))
	return hex.EncodeToString(h[:])
}

// Anchor implements ports.CheckpointAnchor.
func (r *Rekor) Anchor(ctx context.Context, env domain.Envelope) (domain.AnchorReceipt, error) {
	if r.URL == "" || r.Signer == nil {
		return domain.AnchorReceipt{}, errors.New("rekor: URL and signer key are required")
	}
	if len(env.Signatures) == 0 {
		return domain.AnchorReceipt{}, errors.New("rekor: checkpoint is not signed")
	}
	der, err := x509.MarshalPKIXPublicKey(r.Signer)
	if err != nil {
		return domain.AnchorReceipt{}, err
	}
	digest := checkpointDigest(env)
	req := map[string]any{"apiVersion": "0.0.1", "kind": "hashedrekord", "spec": map[string]any{
		"signature": map[string]any{
			"content":   base64.StdEncoding.EncodeToString(env.Signatures[0].Sig),
			"publicKey": map[string]any{"content": base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))},
		},
		"data": map[string]any{"hash": map[string]any{"algorithm": algSHA256, "value": digest}},
	}}
	b, _ := json.Marshal(req)
	hr, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(r.URL, "/")+"/api/v1/log/entries", bytes.NewReader(b))
	if err != nil {
		return domain.AnchorReceipt{}, err
	}
	hr.Header.Set("Content-Type", "application/json")
	resp, err := r.client().Do(hr)
	if err != nil {
		return domain.AnchorReceipt{}, fmt.Errorf("rekor: %w", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return domain.AnchorReceipt{}, err
	}
	if resp.StatusCode != http.StatusCreated {
		return domain.AnchorReceipt{}, fmt.Errorf("rekor: HTTP %d", resp.StatusCode)
	}
	var entries map[string]json.RawMessage
	if err := json.Unmarshal(raw, &entries); err != nil || len(entries) != 1 {
		return domain.AnchorReceipt{}, errors.New("rekor: malformed response")
	}
	for id, e := range entries {
		rec := domain.AnchorReceipt{Digest: digest, Log: r.URL, EntryID: id, Entry: e}
		var le rekorEntry
		if err := json.Unmarshal(e, &le); err != nil {
			return domain.AnchorReceipt{}, errors.New("rekor: malformed entry")
		}
		rec.LogIndex, rec.IntegratedTime = le.LogIndex, time.Unix(le.IntegratedTime, 0).UTC()
		// A receipt is only returned once it verifies.
		return rec, r.VerifyReceipt(ctx, env, rec)
	}
	return domain.AnchorReceipt{}, errors.New("rekor: empty response")
}

// VerifyReceipt implements ports.CheckpointAnchor. It works offline.
func (r *Rekor) VerifyReceipt(_ context.Context, env domain.Envelope, rec domain.AnchorReceipt) error {
	if want := checkpointDigest(env); rec.Digest != want {
		return errors.New("rekor receipt is for another checkpoint")
	}
	var le rekorEntry
	if err := json.Unmarshal(rec.Entry, &le); err != nil {
		return errors.New("rekor receipt: malformed entry")
	}
	body, err := base64.StdEncoding.DecodeString(le.Body)
	if err != nil {
		return errors.New("rekor receipt: malformed body")
	}
	// The recorded entry must be this checkpoint's hash and signature.
	var hk struct {
		Spec struct {
			Signature struct {
				Content string `json:"content"`
			} `json:"signature"`
			Data struct {
				Hash struct {
					Algorithm, Value string
				} `json:"hash"`
			} `json:"data"`
		} `json:"spec"`
	}
	if err := json.Unmarshal(body, &hk); err != nil || hk.Spec.Data.Hash.Value != rec.Digest || hk.Spec.Data.Hash.Algorithm != algSHA256 {
		return errors.New("rekor receipt: the log entry does not record this checkpoint")
	}
	if len(env.Signatures) == 0 || hk.Spec.Signature.Content != base64.StdEncoding.EncodeToString(env.Signatures[0].Sig) {
		return errors.New("rekor receipt: the log entry carries another signature")
	}
	p := le.Verification.InclusionProof
	if p == nil {
		return errors.New("rekor receipt: no inclusion proof")
	}
	leaf := sha256.Sum256(append([]byte{0}, body...))
	if err := verifyInclusion(p.LogIndex, p.TreeSize, leaf[:], p.Hashes, p.RootHash); err != nil {
		return fmt.Errorf("rekor receipt: %w", err)
	}
	if r.RekorKey != nil {
		if err := verifySET(r.RekorKey, le); err != nil {
			return fmt.Errorf("rekor receipt: %w", err)
		}
	}
	return nil
}

// verifyInclusion checks an RFC 6962 (RFC 9162 §2.1.3.2) inclusion proof.
func verifyInclusion(index, size int64, leaf []byte, proofHex []string, rootHex string) error {
	if index < 0 || size <= 0 || index >= size {
		return errors.New("inclusion proof: index out of range")
	}
	root, err := hex.DecodeString(rootHex)
	if err != nil {
		return errors.New("inclusion proof: bad root hash")
	}
	fn, sn := index, size-1
	r := leaf
	for _, ph := range proofHex {
		p, err := hex.DecodeString(ph)
		if err != nil || len(p) != sha256.Size {
			return errors.New("inclusion proof: bad hash")
		}
		if sn == 0 {
			return errors.New("inclusion proof: too long")
		}
		if fn%2 == 1 || fn == sn {
			r = nodeHash(p, r)
			for fn%2 == 0 && fn != 0 {
				fn, sn = fn>>1, sn>>1
			}
		} else {
			r = nodeHash(r, p)
		}
		fn, sn = fn>>1, sn>>1
	}
	if sn != 0 || !bytes.Equal(r, root) {
		return errors.New("inclusion proof does not match the root hash")
	}
	return nil
}

func nodeHash(l, r []byte) []byte {
	h := sha256.New()
	h.Write([]byte{1})
	h.Write(l)
	h.Write(r)
	return h.Sum(nil)
}

// verifySET checks Rekor's signed entry timestamp: an ECDSA signature over
// the canonical JSON of body, integratedTime, logID and logIndex.
func verifySET(key *ecdsa.PublicKey, le rekorEntry) error {
	sig, err := base64.StdEncoding.DecodeString(le.Verification.SignedEntryTimestamp)
	if err != nil || len(sig) == 0 {
		return errors.New("missing signed entry timestamp")
	}
	// encoding/json sorts map keys and does not escape here, which is the
	// canonical form Rekor signs.
	payload, err := json.Marshal(map[string]any{"body": le.Body, "integratedTime": le.IntegratedTime, "logID": le.LogID, "logIndex": le.LogIndex})
	if err != nil {
		return err
	}
	h := sha256.Sum256(payload)
	if !ecdsa.VerifyASN1(key, h[:], sig) {
		return errors.New("signed entry timestamp does not verify")
	}
	return nil
}
