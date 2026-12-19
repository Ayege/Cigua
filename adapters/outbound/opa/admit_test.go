package opa

import (
	"context"
	"crypto/ecdsa"
	"slices"
	"strings"
	"testing"

	"github.com/ayege/cigua/adapters/outbound/attest"
	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
)

// TestAdmitThroughTheBundle runs AdmitArtifact with the real signer and the
// embedded cigua.admission rule: an artifact whose required attestations all
// verify and pass is admitted, and every deny names its reason. The use case must not send
// a nil problems list: Rego would see null, and every artifact
// would be denied without a reason.
func TestAdmitThroughTheBundle(t *testing.T) {
	pol, err := New()
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	signer, stranger := testKey(t), testKey(t)
	hexd, other := strings.Repeat("ab", 32), strings.Repeat("cd", 32)
	digest := "sha256:" + hexd
	attestation := func(s *attest.Signer, hex, predicateType string, predicate map[string]any) domain.Envelope {
		t.Helper()
		e, err := s.Sign(ctx, domain.Statement{
			Subjects:      []domain.Subject{{Name: "model.bin", Digest: map[string]string{"sha256": hex}}},
			PredicateType: predicateType, Predicate: predicate,
		})
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	scan := attestation(signer, hexd, domain.PredicateScan, map[string]any{"passed": true})
	oms := attestation(signer, hexd, domain.PredicateModelSigning, map[string]any{})
	uc := &app.AdmitArtifact{Signer: &attest.Signer{Trusted: []*ecdsa.PublicKey{&signer.Private.PublicKey}}, Policy: pol}
	for _, c := range []struct {
		name     string
		envs     []domain.Envelope
		required []string
		reason   string // empty: admitted
	}{
		{"every required attestation verifies", []domain.Envelope{scan}, []string{domain.PredicateScan}, ""},
		{"two required, both present", []domain.Envelope{scan, oms}, []string{domain.PredicateScan, domain.PredicateModelSigning}, ""},
		{"a required attestation is missing", []domain.Envelope{scan}, []string{domain.PredicateScan, domain.PredicateModelSigning},
			"missing required attestation " + domain.PredicateModelSigning},
		{"nothing required", []domain.Envelope{scan}, nil, "no attestation is required: name at least one (cigua admit --require scan)"},
		{"no attestation", nil, []string{domain.PredicateScan}, "missing required attestation " + domain.PredicateScan},
		{"a failed scan", []domain.Envelope{attestation(signer, hexd, domain.PredicateScan, map[string]any{"passed": false})},
			[]string{domain.PredicateScan}, "scan attestation reports a failed scan"},
		{"another artifact's attestation", []domain.Envelope{scan, attestation(signer, other, domain.PredicateScan, map[string]any{"passed": true})},
			[]string{domain.PredicateScan}, "attestation 1: subject does not match " + digest},
		{"an untrusted signer", []domain.Envelope{attestation(stranger, hexd, domain.PredicateScan, map[string]any{"passed": true})},
			[]string{domain.PredicateScan}, "attestation 0: signature: "},
	} {
		t.Run(c.name, func(t *testing.T) {
			d, err := uc.Admit(ctx, digest, "model", c.envs, c.required)
			if err != nil {
				t.Fatal(err)
			}
			if c.reason == "" {
				if !d.Allowed || d.Action != domain.ActionAllow || len(d.Reasons) != 0 {
					t.Fatalf("want ALLOW with no reasons, got allowed=%v action=%v reasons %q", d.Allowed, d.Action, d.Reasons)
				}
				return
			}
			if d.Allowed || d.Action != domain.ActionBlock {
				t.Fatalf("want DENY, got allowed=%v action=%v reasons %q", d.Allowed, d.Action, d.Reasons)
			}
			if !slices.ContainsFunc(d.Reasons, func(r string) bool { return strings.HasPrefix(r, c.reason) }) {
				t.Fatalf("want a reason starting %q, got %q", c.reason, d.Reasons)
			}
		})
	}
}
