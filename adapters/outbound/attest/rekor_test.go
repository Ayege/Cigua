package attest

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"testing"

	"github.com/cigua/cigua/core/domain"
)

// FakeRekor is an in-process Rekor: it keeps an RFC 6962 Merkle tree of
// entry bodies, answers POST /api/v1/log/entries with an inclusion proof,
// and signs entry timestamps.
type FakeRekor struct {
	mu     sync.Mutex
	leaves [][]byte // entry bodies
	Key    *ecdsa.PrivateKey
	// Tamper, when set, corrupts the returned proof.
	Tamper bool
}

func newFakeRekor(t testing.TB) (*FakeRekor, *httptest.Server) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	f := &FakeRekor{Key: k}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	return f, srv
}

func leafHash(b []byte) []byte { h := sha256.Sum256(append([]byte{0}, b...)); return h[:] }

// mth is the RFC 6962 Merkle tree hash of leaves[lo:hi].
func (f *FakeRekor) mth(lo, hi int) []byte {
	if hi-lo == 1 {
		return leafHash(f.leaves[lo])
	}
	k := 1
	for k*2 < hi-lo {
		k *= 2
	}
	return nodeHash(f.mth(lo, lo+k), f.mth(lo+k, hi))
}

// path is the RFC 6962 audit path for leaf m in leaves[lo:hi].
func (f *FakeRekor) path(m, lo, hi int) [][]byte {
	if hi-lo == 1 {
		return nil
	}
	k := 1
	for k*2 < hi-lo {
		k *= 2
	}
	if m-lo < k {
		return append(f.path(m, lo, lo+k), f.mth(lo+k, hi))
	}
	return append(f.path(m, lo+k, hi), f.mth(lo, lo+k))
}

func (f *FakeRekor) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || r.URL.Path != "/api/v1/log/entries" {
		http.NotFound(w, r)
		return
	}
	body, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	defer f.mu.Unlock()
	// A few dummy entries first, so proofs have depth.
	for len(f.leaves) < 3 {
		f.leaves = append(f.leaves, []byte("other-"+strconv.Itoa(len(f.leaves))))
	}
	f.leaves = append(f.leaves, body)
	idx, size := len(f.leaves)-1, len(f.leaves)
	var hashes []string
	for _, h := range f.path(idx, 0, size) {
		hashes = append(hashes, hex.EncodeToString(h))
	}
	root := hex.EncodeToString(f.mth(0, size))
	if f.Tamper {
		root = hex.EncodeToString(make([]byte, 32))
	}
	b64 := base64.StdEncoding.EncodeToString(body)
	le := map[string]any{"body": b64, "integratedTime": int64(1764670000), "logID": "c0ffee", "logIndex": int64(idx)}
	payload, _ := json.Marshal(le)
	d := sha256.Sum256(payload)
	set, _ := ecdsa.SignASN1(rand.Reader, f.Key, d[:])
	le["verification"] = map[string]any{
		"inclusionProof":       map[string]any{"hashes": hashes, "logIndex": int64(idx), "rootHash": root, "treeSize": int64(size)},
		"signedEntryTimestamp": base64.StdEncoding.EncodeToString(set),
	}
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(map[string]any{"uuid-" + strconv.Itoa(idx): le})
}

func signedCheckpoint(t *testing.T) (*Signer, domain.Envelope) {
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	s := &Signer{Private: priv, Trusted: []*ecdsa.PublicKey{&priv.PublicKey}}
	env, err := s.Sign(context.Background(), domain.Statement{Subjects: []domain.Subject{{Name: "log", Digest: map[string]string{"sha256": "ab"}}}, PredicateType: "p"})
	if err != nil {
		t.Fatal(err)
	}
	return s, env
}

func TestRekorAnchorAndVerify(t *testing.T) {
	f, srv := newFakeRekor(t)
	s, env := signedCheckpoint(t)
	r := &Rekor{URL: srv.URL, Signer: &s.Private.PublicKey, RekorKey: &f.Key.PublicKey}
	for i := 0; i < 5; i++ { // several entries: different proof shapes
		rec, err := r.Anchor(context.Background(), env)
		if err != nil {
			t.Fatalf("anchor %d: %v", i, err)
		}
		if rec.EntryID == "" || rec.LogIndex != int64(3+i) {
			t.Fatalf("receipt %+v", rec)
		}
		if err := r.VerifyReceipt(context.Background(), env, rec); err != nil {
			t.Fatalf("verify %d: %v", i, err)
		}
	}
	_, other := signedCheckpoint(t)
	rec, _ := r.Anchor(context.Background(), env)
	if r.VerifyReceipt(context.Background(), other, rec) == nil {
		t.Fatal("a receipt must not verify another checkpoint")
	}
	rec.Entry = []byte(`{"body":"` + base64.StdEncoding.EncodeToString([]byte(`{"spec":{}}`)) + `"}`)
	if r.VerifyReceipt(context.Background(), env, rec) == nil {
		t.Fatal("an entry that records another hash must fail")
	}
}

func TestRekorRejectsBadProofsAndTimestamps(t *testing.T) {
	f, srv := newFakeRekor(t)
	s, env := signedCheckpoint(t)
	f.Tamper = true
	if _, err := (&Rekor{URL: srv.URL, Signer: &s.Private.PublicKey}).Anchor(context.Background(), env); err == nil {
		t.Fatal("a proof that does not reach the root must fail")
	}
	f.Tamper = false
	wrong, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if _, err := (&Rekor{URL: srv.URL, Signer: &s.Private.PublicKey, RekorKey: &wrong.PublicKey}).Anchor(context.Background(), env); err == nil {
		t.Fatal("a timestamp signed by another key must fail")
	}
	if _, err := (&Rekor{Signer: &s.Private.PublicKey}).Anchor(context.Background(), env); err == nil {
		t.Fatal("a URL is required")
	}
}

func TestVerifyInclusionEdgeCases(t *testing.T) {
	leaf := leafHash([]byte("x"))
	root := hex.EncodeToString(leaf)
	if err := verifyInclusion(0, 1, leaf, nil, root); err != nil {
		t.Fatalf("single-leaf tree: %v", err)
	}
	for _, c := range []struct{ i, n int64 }{{-1, 1}, {1, 1}, {0, 0}} {
		if verifyInclusion(c.i, c.n, leaf, nil, root) == nil {
			t.Errorf("index %d size %d must fail", c.i, c.n)
		}
	}
	if verifyInclusion(0, 2, leaf, []string{"zz"}, root) == nil {
		t.Error("bad hex must fail")
	}
}
