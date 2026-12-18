package attest

import (
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// writePolicyFiles writes name -> content under dir.
func writePolicyFiles(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for n, c := range files {
		p := filepath.Join(dir, filepath.FromSlash(n))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(c), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// signPolicyDir signs dir with s at signedAt and writes its bundle.dsse.
func signPolicyDir(t *testing.T, s *Signer, dir string, signedAt time.Time) []byte {
	t.Helper()
	pd, err := ReadPolicyDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	e, err := s.Sign(context.Background(), PolicyStatement(pd, signedAt))
	if err != nil {
		t.Fatal(err)
	}
	b, err := MarshalEnvelope(e)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, PolicyEnvelopeFile), b, 0o600); err != nil {
		t.Fatal(err)
	}
	return b
}

// TestPolicyStatementShape: the statement for two known files, with digests
// computed outside Go with Python hashlib (sha256 of each file, and the
// subject over "a.rego\0<hex>\nsub/b.rego\0<hex>\n").
func TestPolicyStatementShape(t *testing.T) {
	pd := PolicyDir{Name: "custom", Files: map[string][]byte{"sub/b.rego": []byte("package b\n"), "a.rego": []byte("package a\n")}}
	st := PolicyStatement(pd, time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC))
	got, err := MarshalStatement(st)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"_type":"https://in-toto.io/Statement/v1",` +
		`"subject":[{"name":"custom","digest":{"sha256":"8b507996129714e10efc37a5a02dc331738f56e37d2d64e8b15253317d6d1201"}}],` +
		`"predicateType":"https://cigua.dev/attestation/policy-bundle/v1",` +
		`"predicate":{"files":[` +
		`{"digest":{"sha256":"7b39baa38a2ec2b8d111bbbd8e448e80226477ab40105d9d2123d4dc18067438"},"name":"a.rego"},` +
		`{"digest":{"sha256":"983aab874348ab0e62d9fa51e0719b12f570234284c1f21c740bb6d3ca7cf11d"},"name":"sub/b.rego"}],` +
		`"signed_at":"2026-12-07T10:00:00Z"}}`
	if string(got) != want {
		t.Fatalf("statement\n got %s\nwant %s", got, want)
	}
}

func TestPolicyBundleVerifies(t *testing.T) {
	s := keys(t)
	dir := t.TempDir()
	writePolicyFiles(t, dir, map[string]string{"a.rego": "package a\n", "sub/b.rego": "package b\n", "data.json": "{}"})
	at := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	signPolicyDir(t, s, dir, at)
	pd, err := ReadPolicyDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(pd.Files) != 3 || pd.Envelope == nil {
		t.Fatalf("read %d files, envelope %v; want 3 files and the envelope apart", len(pd.Files), pd.Envelope != nil)
	}
	m, err := VerifyPolicyDir(context.Background(), pd, KeyVerifier{Keys: []*ecdsa.PublicKey{&s.Private.PublicKey}})
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Files) != 3 || !m.SignedAt.Equal(at) || m.Signer != "key "+KeyID(&s.Private.PublicKey) || !strings.HasPrefix(m.Digest, "sha256:") {
		t.Fatalf("manifest %+v", m)
	}
}

// TestPolicyBundleRefusals: every change after signing, a wrong key, a
// missing or foreign envelope and a replayed older envelope stop the load,
// and the error names what differs.
func TestPolicyBundleRefusals(t *testing.T) {
	s := keys(t)
	trusted := KeyVerifier{Keys: []*ecdsa.PublicKey{&s.Private.PublicKey}}
	at := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	base := map[string]string{"a.rego": "package a\n", "sub/b.rego": "package b\n", "data.json": "{}"}
	for _, tt := range []struct {
		name   string
		change func(t *testing.T, dir string)
		v      EnvelopeVerifier
		is     error
		want   string
	}{
		{"one changed byte", func(t *testing.T, dir string) {
			writePolicyFiles(t, dir, map[string]string{"a.rego": "package A\n"})
		}, trusted, ErrPolicyContents, `changed: "a.rego"`},
		{"missing file", func(t *testing.T, dir string) {
			if err := os.Remove(filepath.Join(dir, "data.json")); err != nil {
				t.Fatal(err)
			}
		}, trusted, ErrPolicyContents, `missing: "data.json"`},
		{"extra file", func(t *testing.T, dir string) {
			writePolicyFiles(t, dir, map[string]string{"sub/evil.rego": "package evil\n"})
		}, trusted, ErrPolicyContents, `not in the manifest: "sub/evil.rego"`},
		{"wrong key", func(*testing.T, string) {}, KeyVerifier{Keys: []*ecdsa.PublicKey{&keys(t).Private.PublicKey}}, ErrPolicySignature, "no signature verified"},
		{"no trusted key", func(*testing.T, string) {}, KeyVerifier{}, ErrPolicySignature, "no trusted keys"},
		{"no envelope", func(t *testing.T, dir string) {
			if err := os.Remove(filepath.Join(dir, PolicyEnvelopeFile)); err != nil {
				t.Fatal(err)
			}
		}, trusted, ErrPolicyUnsigned, "no bundle.dsse"},
		{"tampered payload", func(t *testing.T, dir string) {
			p := filepath.Join(dir, PolicyEnvelopeFile)
			b, _ := os.ReadFile(p)
			e, _ := UnmarshalEnvelope(b)
			e.Payload = []byte(strings.Replace(string(e.Payload), "2026-12-07", "2027-12-07", 1))
			out, _ := MarshalEnvelope(e)
			if err := os.WriteFile(p, out, 0o600); err != nil {
				t.Fatal(err)
			}
		}, trusted, ErrPolicySignature, "no signature verified"},
		{"model signature in place of the bundle", func(t *testing.T, dir string) {
			_ = os.Remove(filepath.Join(dir, PolicyEnvelopeFile))
			st, err := ModelStatement(dir, nil)
			if err != nil {
				t.Fatal(err)
			}
			e, _ := s.Sign(context.Background(), st)
			b, _ := MarshalEnvelope(e)
			if err := os.WriteFile(filepath.Join(dir, PolicyEnvelopeFile), b, 0o600); err != nil {
				t.Fatal(err)
			}
		}, trusted, ErrPolicySignature, "not a policy bundle"},
		{"replayed older envelope", func(t *testing.T, dir string) {
			old, _ := os.ReadFile(filepath.Join(dir, PolicyEnvelopeFile))
			writePolicyFiles(t, dir, map[string]string{"a.rego": "package a\n\nallow := true\n"})
			signPolicyDir(t, s, dir, at.Add(time.Hour))
			if err := os.WriteFile(filepath.Join(dir, PolicyEnvelopeFile), old, 0o600); err != nil {
				t.Fatal(err)
			}
		}, trusted, ErrPolicyContents, `changed: "a.rego"`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			writePolicyFiles(t, dir, base)
			signPolicyDir(t, s, dir, at)
			tt.change(t, dir)
			pd, err := ReadPolicyDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			_, err = VerifyPolicyDir(context.Background(), pd, tt.v)
			if !errors.Is(err, tt.is) || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("err = %v, want %v containing %q", err, tt.is, tt.want)
			}
		})
	}
}

// TestPolicyManifestRefusesBadEntries: a signed statement whose file list
// is malformed is refused even when the signature verifies.
func TestPolicyManifestRefusesBadEntries(t *testing.T) {
	s := keys(t)
	pd := PolicyDir{Name: "x", Files: map[string][]byte{"a.rego": []byte("package a\n")}}
	good := PolicyStatement(pd, time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC))
	for name, edit := range map[string]func(map[string]any){
		"duplicate name": func(p map[string]any) {
			f := p["files"].([]any)
			p["files"] = append(f, f[0])
		},
		"no signed_at": func(p map[string]any) { delete(p, "signed_at") },
		"path escape": func(p map[string]any) {
			p["files"] = []any{map[string]any{"name": "../a.rego", "digest": map[string]any{"sha256": "00"}}}
		},
		"no files list": func(p map[string]any) { p["files"] = "a.rego" },
	} {
		t.Run(name, func(t *testing.T) {
			b, _ := json.Marshal(good.Predicate)
			var pred map[string]any
			_ = json.Unmarshal(b, &pred)
			edit(pred)
			st := good
			st.Predicate = pred
			e, err := s.Sign(context.Background(), st)
			if err != nil {
				t.Fatal(err)
			}
			pd.Envelope, _ = MarshalEnvelope(e)
			if _, err := VerifyPolicyDir(context.Background(), pd, KeyVerifier{Keys: []*ecdsa.PublicKey{&s.Private.PublicKey}}); err == nil {
				t.Fatal("malformed manifest verified")
			}
		})
	}
}

// TestReadPolicyDirConfigMapLayout: a ConfigMap volume keeps its files in
// ..<timestamp>/ behind a ..data link; only the visible names count.
func TestReadPolicyDirConfigMapLayout(t *testing.T) {
	dir := t.TempDir()
	ts := "..2026_12_07_10_00_00.000000001"
	writePolicyFiles(t, dir, map[string]string{ts + "/a.rego": "package a\n", ts + "/" + PolicyEnvelopeFile: "{}"})
	for old, link := range map[string]string{ts: "..data", "..data/a.rego": "a.rego", "..data/" + PolicyEnvelopeFile: PolicyEnvelopeFile} {
		if err := os.Symlink(old, filepath.Join(dir, link)); err != nil {
			t.Fatal(err)
		}
	}
	pd, err := ReadPolicyDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(pd.Files) != 1 || string(pd.Files["a.rego"]) != "package a\n" || string(pd.Envelope) != "{}" {
		t.Fatalf("files %v envelope %q", pd.Files, pd.Envelope)
	}
}

func TestReadPolicyDirRefusesEscapes(t *testing.T) {
	outside := t.TempDir()
	writePolicyFiles(t, outside, map[string]string{"x.rego": "package x\n"})
	for name, link := range map[string]string{
		"symlink out of the directory": filepath.Join(outside, "x.rego"),
		"symlink to a directory":       ".",
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.Symlink(link, filepath.Join(dir, "x.rego")); err != nil {
				t.Fatal(err)
			}
			if _, err := ReadPolicyDir(dir); err == nil {
				t.Fatal("read through a symlink that leaves the directory or names one")
			}
		})
	}
}

// TestParsePublicKeysForRotation: a key file may hold several PEM public
// keys, so one chart value or file trusts the old and the new key during a
// rotation. Any block that is not an ECDSA public key fails the whole file
// (a pasted private key, a truncated block), and a file with no key fails
// too.
func TestParsePublicKeysForRotation(t *testing.T) {
	_, oldPub, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	newPriv, newPub, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	both := append(append([]byte{}, oldPub...), newPub...)
	keys, err := ParsePublicKeys(both)
	if err != nil || len(keys) != 2 {
		t.Fatalf("two keys: %d, %v", len(keys), err)
	}
	k0, _ := ParsePublicKey(oldPub)
	k1, _ := ParsePublicKey(newPub)
	if KeyID(keys[0]) != KeyID(k0) || KeyID(keys[1]) != KeyID(k1) {
		t.Fatal("keys out of order or not the ones in the file")
	}
	for name, b := range map[string][]byte{
		"empty":                    nil,
		"no PEM block":             []byte("not a key\n"),
		"a private key after one":  append(append([]byte{}, oldPub...), newPriv...),
		"a truncated public block": append(append([]byte{}, oldPub...), []byte("-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n")...),
		"text after the last key":  append(append([]byte{}, oldPub...), []byte("trailing\n")...),
	} {
		if _, err := ParsePublicKeys(b); err == nil {
			t.Errorf("%s: parsed", name)
		}
	}
}

// B542: the names in a bundle mismatch are quoted and at most maxNamed of
// each kind are named, as for a model (B399): the error becomes a
// Kubernetes condition and an event, and a file name is the author's
// choice. A name cannot pass a control character, and a bundle of
// thousands of files cannot make the message thousands of names long.
func TestPolicyBundleMismatchNamesAreQuotedAndBounded(t *testing.T) {
	s := keys(t)
	trusted := KeyVerifier{Keys: []*ecdsa.PublicKey{&s.Private.PublicKey}}
	at := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	writePolicyFiles(t, dir, map[string]string{"a.rego": "package a\n", "gone\n.json": "{}"})
	signPolicyDir(t, s, dir, at)
	if err := os.Remove(filepath.Join(dir, "gone\n.json")); err != nil {
		t.Fatal(err)
	}
	writePolicyFiles(t, dir, map[string]string{"a.rego": "package A\n", "evil\x1b[2J\u202e.rego": "package evil\n"})
	for i := range maxNamed + 2 {
		writePolicyFiles(t, dir, map[string]string{fmt.Sprintf("extra-%02d.rego", i): "package x\n"})
	}
	pd, err := ReadPolicyDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	_, err = VerifyPolicyDir(context.Background(), pd, trusted)
	if !errors.Is(err, ErrPolicyContents) {
		t.Fatalf("err = %v", err)
	}
	msg := err.Error()
	for _, want := range []string{`missing: "gone\n.json"`, `changed: "a.rego"`, `"evil\x1b[2J\u202e.rego"`, ` and 3 more`} {
		if !strings.Contains(msg, want) {
			t.Errorf("%q is missing from %q", want, msg)
		}
	}
	for _, bad := range []string{"\x1b", "\u202e", "\n", "extra-09"} {
		if strings.Contains(msg, bad) {
			t.Errorf("%q leaks into %q", bad, msg)
		}
	}
}

// B542: a file that is not a regular file is named quoted too.
func TestReadPolicyDirQuotesTheOddFileName(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("sub", filepath.Join(dir, "evil\x1b[2Jlink")); err != nil {
		t.Skip("no symlinks:", err)
	}
	_, err := ReadPolicyDir(dir)
	if err == nil || strings.Contains(err.Error(), "\x1b") || !strings.Contains(err.Error(), `"evil\x1b[2Jlink" is not a regular file`) {
		t.Fatalf("err = %v", err)
	}
}

// B542 audit: a model's symlink is named quoted too.
func TestModelStatementQuotesTheSymlinkName(t *testing.T) {
	dir := t.TempDir()
	writePolicyFiles(t, dir, map[string]string{"config.json": "{}"})
	if err := os.Symlink("config.json", filepath.Join(dir, "evil\x1b[2J\u202elink")); err != nil {
		t.Skip("no symlinks:", err)
	}
	_, err := ModelStatement(dir, nil)
	if err == nil || strings.ContainsAny(err.Error(), "\x1b\u202e") || !strings.Contains(err.Error(), `symlink "evil\x1b[2J\u202elink" is not allowed`) {
		t.Fatalf("err = %v", err)
	}
}
