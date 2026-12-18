package opa

import (
	"context"
	"crypto/ecdsa"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ayege/cigua/adapters/outbound/attest"
	"github.com/ayege/cigua/core/domain"
)

const customRule = `package custom.bundle

import rego.v1

decision := {"action": "block", "reasons": ["signed rule"]}
`

func testKey(t *testing.T) *attest.Signer {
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

func write(t *testing.T, dir string, files map[string]string) {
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

// sign writes dir's bundle.dsse, signed by s at signedAt.
func sign(t *testing.T, s *attest.Signer, dir string, signedAt time.Time) {
	t.Helper()
	pd, err := attest.ReadPolicyDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	e, err := s.Sign(context.Background(), attest.PolicyStatement(pd, signedAt))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := attest.MarshalEnvelope(e)
	if err := os.WriteFile(filepath.Join(dir, attest.PolicyEnvelopeFile), b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func trust(s *attest.Signer) attest.KeyVerifier {
	return attest.KeyVerifier{Keys: []*ecdsa.PublicKey{&s.Private.PublicKey}}
}

var signedAt = time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)

// TestLoadVerifiesSignedDir (ADR-0045): a signed directory loads, and its
// rules are in effect; Bundles says who signed it and when.
func TestLoadVerifiesSignedDir(t *testing.T) {
	s := testKey(t)
	dir := t.TempDir()
	write(t, dir, map[string]string{"bundle.rego": customRule})
	sign(t, s, dir, signedAt)
	d, err := Load(Options{Dirs: []string{dir}, Verifier: trust(s)})
	if err != nil {
		t.Fatal(err)
	}
	dec, err := d.Decide(context.Background(), "custom/bundle/decision", map[string]any{})
	if err != nil || dec.Action != domain.ActionBlock {
		t.Fatalf("decision %+v %v", dec, err)
	}
	b := d.Bundles()
	if len(b) != 1 || !b[0].Signed || b[0].Dir != dir || !b[0].SignedAt.Equal(signedAt) ||
		b[0].Signer != "key "+attest.KeyID(&s.Private.PublicKey) || b[0].Files != 1 || b[0].Unsigned != "" {
		t.Fatalf("bundles %+v", b)
	}
}

// TestLoadRefusesTamperedDir: a changed byte, a missing or extra file, a
// wrong key and a directory without bundle.dsse each stop the load, with
// the reason the metric and readiness report.
func TestLoadRefusesTamperedDir(t *testing.T) {
	s := testKey(t)
	for _, tt := range []struct {
		name   string
		change func(t *testing.T, dir string)
		key    *attest.Signer
		reason string
		want   string
	}{
		{"one changed byte", func(t *testing.T, dir string) {
			write(t, dir, map[string]string{"bundle.rego": strings.Replace(customRule, "block", "allow", 1)})
		}, s, ReasonContents, `changed: "bundle.rego"`},
		{"missing file", func(t *testing.T, dir string) {
			if err := os.Remove(filepath.Join(dir, "more.rego")); err != nil {
				t.Fatal(err)
			}
		}, s, ReasonContents, `missing: "more.rego"`},
		{"extra file", func(t *testing.T, dir string) {
			write(t, dir, map[string]string{"override.rego": "package custom.extra\n\nimport rego.v1\n\nx := 1\n"})
		}, s, ReasonContents, `not in the manifest: "override.rego"`},
		{"wrong key", func(*testing.T, string) {}, testKey(t), ReasonSignature, "no signature verified"},
		{"unsigned", func(t *testing.T, dir string) {
			if err := os.Remove(filepath.Join(dir, attest.PolicyEnvelopeFile)); err != nil {
				t.Fatal(err)
			}
		}, s, ReasonUnsigned, "--allow-unsigned-policy"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			write(t, dir, map[string]string{"bundle.rego": customRule, "more.rego": "package custom.more\n\nimport rego.v1\n\ny := 2\n"})
			sign(t, s, dir, signedAt)
			tt.change(t, dir)
			_, err := Load(Options{Dirs: []string{dir}, Verifier: trust(tt.key)})
			var be *BundleError
			if !errors.As(err, &be) || be.Reason != tt.reason || be.Dir != dir || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("err = %v, want a %s BundleError for %s containing %q", err, tt.reason, dir, tt.want)
			}
		})
	}
}

// TestLoadUnsignedNeedsTheFlag: an unsigned directory runs only with
// AllowUnsigned, and is then reported as unsigned.
func TestLoadUnsignedNeedsTheFlag(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, map[string]string{"bundle.rego": customRule})
	if _, err := Load(Options{Dirs: []string{dir}}); err == nil || !strings.Contains(err.Error(), "--allow-unsigned-policy") {
		t.Fatalf("unsigned dir loaded without the flag: %v", err)
	}
	d, err := Load(Options{Dirs: []string{dir}, AllowUnsigned: true})
	if err != nil {
		t.Fatal(err)
	}
	if b := d.Bundles(); len(b) != 1 || b[0].Signed || b[0].Unsigned != "no bundle.dsse" {
		t.Fatalf("bundles %+v", b)
	}
	// A signed directory with no key configured runs unsigned only with the flag.
	sign(t, testKey(t), dir, signedAt)
	if _, err := Load(Options{Dirs: []string{dir}}); err == nil {
		t.Fatal("signed dir loaded with no key and no flag")
	}
	d, err = Load(Options{Dirs: []string{dir}, AllowUnsigned: true})
	if err != nil {
		t.Fatal(err)
	}
	if b := d.Bundles(); b[0].Signed || !strings.Contains(b[0].Unsigned, "no trusted key") {
		t.Fatalf("bundles %+v", b)
	}
}

// TestAllowUnsignedDoesNotExcuseABadSignature: with a key configured, an
// envelope that does not verify stops the load even with the flag.
func TestAllowUnsignedDoesNotExcuseABadSignature(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, map[string]string{"bundle.rego": customRule})
	sign(t, testKey(t), dir, signedAt)
	_, err := Load(Options{Dirs: []string{dir}, Verifier: trust(testKey(t)), AllowUnsigned: true})
	var be *BundleError
	if !errors.As(err, &be) || be.Reason != ReasonSignature {
		t.Fatalf("err = %v, want a signature BundleError", err)
	}
}

// TestLoadRefusesRollback: on reload, a validly signed bundle older than
// the one in effect (a replayed earlier directory and envelope) is refused.
func TestLoadRefusesRollback(t *testing.T) {
	s := testKey(t)
	dir := t.TempDir()
	write(t, dir, map[string]string{"bundle.rego": customRule})
	sign(t, s, dir, signedAt)
	oldEnv, _ := os.ReadFile(filepath.Join(dir, attest.PolicyEnvelopeFile))
	write(t, dir, map[string]string{"bundle.rego": strings.Replace(customRule, "signed rule", "newer rule", 1)})
	sign(t, s, dir, signedAt.Add(time.Hour))
	cur, err := Load(Options{Dirs: []string{dir}, Verifier: trust(s)})
	if err != nil {
		t.Fatal(err)
	}
	// Replay: the earlier files and their envelope.
	write(t, dir, map[string]string{"bundle.rego": customRule})
	if err := os.WriteFile(filepath.Join(dir, attest.PolicyEnvelopeFile), oldEnv, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = Load(Options{Dirs: []string{dir}, Verifier: trust(s), Previous: cur.Bundles()})
	var be *BundleError
	if !errors.As(err, &be) || be.Reason != ReasonRollback || !strings.Contains(err.Error(), "2026-12-07T10:00:00Z") {
		t.Fatalf("err = %v, want a rollback BundleError", err)
	}
	// The same bundle signed again later loads.
	sign(t, s, dir, signedAt.Add(2*time.Hour))
	if _, err := Load(Options{Dirs: []string{dir}, Verifier: trust(s), Previous: cur.Bundles()}); err != nil {
		t.Fatal(err)
	}
}

// TestEmbeddedBundleNeedsNoFlag: the bundle in the binary loads with no key
// and no flag.
func TestEmbeddedBundleNeedsNoFlag(t *testing.T) {
	d, err := New()
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Bundles()) != 0 {
		t.Fatalf("embedded-only decider lists directories: %+v", d.Bundles())
	}
}
