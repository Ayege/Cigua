package attest

import (
	"context"
	"crypto/ecdsa"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ayege/cigua/core/domain"
)

func keys(t *testing.T) *Signer {
	t.Helper()
	priv, _, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	k, err := ParsePrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return &Signer{Private: k}
}

func TestSignVerifyRoundTrip(t *testing.T) {
	s := keys(t)
	st := domain.Statement{Subjects: []domain.Subject{{Name: "m", Digest: map[string]string{"sha256": "ab"}}},
		PredicateType: domain.PredicateScan, Predicate: map[string]any{"passed": true}}
	env, err := s.Sign(context.Background(), st)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := MarshalEnvelope(env)
	env2, err := UnmarshalEnvelope(b)
	if err != nil {
		t.Fatal(err)
	}
	verifier := &Signer{Trusted: []*ecdsa.PublicKey{&s.Private.PublicKey}}
	got, err := verifier.Verify(context.Background(), env2)
	if err != nil || got.Predicate["passed"] != true || got.Subjects[0].Digest["sha256"] != "ab" {
		t.Fatalf("verify: %+v %v", got, err)
	}
	// Tampered payload fails.
	env2.Payload = append([]byte{}, env2.Payload...)
	env2.Payload[len(env2.Payload)-3] ^= 1
	if _, err := verifier.Verify(context.Background(), env2); err == nil {
		t.Fatal("tampered envelope verified")
	}
	// Wrong key fails.
	if _, err := keys(t).Verify(context.Background(), env); err == nil {
		t.Fatal("verified with an untrusted key")
	}
}

func TestModelSigning(t *testing.T) {
	dir := t.TempDir()
	write := func(n, c string) {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, n)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, n), []byte(c), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("config.json", `{"a":1}`)
	write("weights/model.safetensors", "weights")
	write("README.md", "ignored")
	st, err := ModelStatement(dir, []string{"README.md"})
	if err != nil {
		t.Fatal(err)
	}
	if n := len(st.Predicate["resources"].([]any)); n != 2 {
		t.Fatalf("resources = %d, want 2", n)
	}
	if err := VerifyModel(dir, st); err != nil {
		t.Fatal(err)
	}
	write("README.md", "changed but ignored")
	if err := VerifyModel(dir, st); err != nil {
		t.Fatalf("ignored file must not break verification: %v", err)
	}
	write("weights/model.safetensors", "backdoored")
	if err := VerifyModel(dir, st); err == nil {
		t.Fatal("modified weights verified")
	}
}

// B399: a model that does not match its signature fails with the files that
// differ from the signed resources, named and quoted: modified, added and
// removed, at most maxNamed of each.
func TestVerifyModelNamesTheFilesThatDiffer(t *testing.T) {
	dir := t.TempDir()
	write := func(n, c string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, n)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, n), []byte(c), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("config.json", `{"a":1}`)
	write("weights/model.safetensors", "weights")
	write("tokenizer.json", "{}")
	st, err := ModelStatement(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	write("weights/model.safetensors", "backdoored")
	write("extra\x1b[2J.py", "import os")
	if err := os.Remove(filepath.Join(dir, "tokenizer.json")); err != nil {
		t.Fatal(err)
	}
	err = VerifyModel(dir, st)
	want := `model contents do not match the signature: modified "weights/model.safetensors"; added "extra\x1b[2J.py"; removed "tokenizer.json"`
	if err == nil || err.Error() != want {
		t.Fatalf("err = %v\nwant %s", err, want)
	}

	// Many changes: the first maxNamed of a kind, then how many more.
	for i := range maxNamed + 2 {
		write(fmt.Sprintf("shard-%02d.bin", i), "x")
	}
	if err := VerifyModel(dir, st); err == nil || !strings.Contains(err.Error(), `added "extra\x1b[2J.py", "shard-00.bin", `) ||
		!strings.Contains(err.Error(), ` and 3 more;`) || strings.Contains(err.Error(), "shard-09") {
		t.Fatalf("err = %v", err)
	}

	// The manifest digest decides: files that match the signed resources
	// still fail against another digest, and a statement without resources
	// in this form fails without names.
	fresh, err := ModelStatement(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	fresh.Subjects[0].Digest = map[string]string{algSHA256: "00"}
	if err := VerifyModel(dir, fresh); err == nil || !strings.HasSuffix(err.Error(), "every file matches its signed digest, but not the signed manifest digest") {
		t.Fatalf("other manifest digest: %v", err)
	}
	delete(fresh.Predicate, "resources")
	if err := VerifyModel(dir, fresh); err == nil || err.Error() != "model contents do not match the signature (files added, removed or modified)" {
		t.Fatalf("no resources: %v", err)
	}
}

func TestPAE(t *testing.T) {
	// Test vector from the DSSE specification.
	if got := string(PAE("http://example.com/HelloWorld", []byte("hello world"))); got != "DSSEv1 29 http://example.com/HelloWorld 11 hello world" {
		t.Fatalf("PAE = %q", got)
	}
}
