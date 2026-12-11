package app

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports/fakes"
)

// TestAdmitRefusesMalformedDigests: only sha256 with 64 lowercase hex
// characters reaches the policy (B175).
func TestAdmitRefusesMalformedDigests(t *testing.T) {
	called := false
	pol := &fakes.Policy{Rules: map[string]func(map[string]any) domain.Decision{RuleAdmission: func(map[string]any) domain.Decision {
		called = true
		return domain.Decision{Allowed: true}
	}}}
	uc := &AdmitArtifact{Signer: fakes.Signer{Key: "k1"}, Policy: pol}
	hex64 := strings.Repeat("0a", 32)
	for _, d := range []string{
		"", "sha256:", "sha256:ab", "ab" + hex64[2:], "sha512:" + hex64, "SHA256:" + hex64,
		"sha256:" + strings.ToUpper(hex64), "sha256:" + hex64 + "00", "sha256:" + hex64[:62] + "zz",
		"sha256: " + hex64[1:],
	} {
		called = false
		if _, err := uc.Admit(context.Background(), d, "model", nil, []string{"scan"}); !errors.Is(err, ErrBadDigest) {
			t.Errorf("%q: want ErrBadDigest, got %v", d, err)
		}
		if called {
			t.Errorf("%q: the policy must not be asked", d)
		}
	}
	if _, err := uc.Admit(context.Background(), "sha256:"+hex64, "model", nil, []string{"scan"}); err != nil || !called {
		t.Fatalf("a well-formed digest reaches the policy: err %v called %v", err, called)
	}
}

// TestAdmitBindsAttestationsToTheDigest: only an attestation whose subject
// names the artifact's digest, under the same algorithm, reaches the policy
// as evidence; any other is a problem, so an attestation for one artifact
// cannot admit another.
func TestAdmitBindsAttestationsToTheDigest(t *testing.T) {
	hexd, other := strings.Repeat("ab", 32), strings.Repeat("cd", 32)
	var in map[string]any
	pol := &fakes.Policy{Rules: map[string]func(map[string]any) domain.Decision{RuleAdmission: func(x map[string]any) domain.Decision {
		in = x
		return domain.Decision{}
	}}}
	signer := stmtSigner{"k1"}
	uc := &AdmitArtifact{Signer: signer, Policy: pol}
	attest := func(subjects ...domain.Subject) domain.Envelope {
		env, _ := signer.Sign(context.Background(), domain.Statement{Subjects: subjects, PredicateType: "https://cigua.dev/attestation/scan/v1",
			Predicate: map[string]any{"result": "pass", "findings": 0}})
		return env
	}
	cases := []struct {
		name     string
		env      domain.Envelope
		evidence bool
		problem  string
	}{
		{"this digest", attest(domain.Subject{Name: "model", Digest: map[string]string{"sha256": hexd}}), true, ""},
		{"one of several subjects", attest(domain.Subject{Digest: map[string]string{"sha256": other}}, domain.Subject{Digest: map[string]string{"sha256": hexd}}), true, ""},
		{"another digest", attest(domain.Subject{Digest: map[string]string{"sha256": other}}), false, "attestation 0: subject does not match sha256:" + hexd},
		{"same hex, another algorithm", attest(domain.Subject{Digest: map[string]string{"sha512": hexd}}), false, "attestation 0: subject does not match sha256:" + hexd},
		{"no subject", attest(), false, "attestation 0: subject does not match sha256:" + hexd},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := uc.Admit(context.Background(), "sha256:"+hexd, "model", []domain.Envelope{tc.env}, []string{"scan"}); err != nil {
				t.Fatal(err)
			}
			atts, problems := in["attestations"].([]any), in["problems"].([]any)
			if atts == nil || problems == nil {
				t.Fatalf("a nil list reaches Rego as null (B395): attestations %#v problems %#v", atts, problems)
			}
			if tc.evidence {
				// The predicate reaches Rego as plain JSON values.
				want := map[string]any{"predicate_type": "https://cigua.dev/attestation/scan/v1", "predicate": map[string]any{"result": "pass", "findings": json.Number("0")}}
				if len(problems) != 0 || len(atts) != 1 || !reflect.DeepEqual(atts[0], want) {
					t.Fatalf("want the attestation as evidence: attestations %+v problems %+v", atts, problems)
				}
				return
			}
			if len(atts) != 0 || len(problems) != 1 || problems[0] != tc.problem {
				t.Fatalf("want problem %q and no evidence: attestations %+v problems %+v", tc.problem, atts, problems)
			}
		})
	}
}
