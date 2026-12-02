package kyverno

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/thureon/thureon/api/v1alpha1"
	"github.com/thureon/thureon/core/domain"
)

func TestRender(t *testing.T) {
	sp := &v1alpha1.ScanPolicy{}
	sp.Name = "models"
	sp.Spec = v1alpha1.ScanPolicySpec{
		ImageReferences:      []string{"registry.example/models/*"},
		RequireSignature:     true,
		PublicKeys:           []string{"-----BEGIN PUBLIC KEY-----\nabc\n-----END PUBLIC KEY-----\n"},
		RequiredAttestations: []string{domain.PredicateScan},
	}
	p, err := Render(sp)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(p)
	for _, want := range []string{`"kind":"ImageValidatingPolicy"`, `"name":"thureon-models"`, `"Deny"`, `"insecureIgnoreTlog":true`,
		`"type":"https://thureon.dev/attestation/scan/v1"`, "extractPayload(image, attestations.att0).passed == true",
		"verifyImageSignatures(image, [attestors.thureon])", `"glob":"registry.example/models/*"`} {
		if !strings.Contains(string(b), want) {
			t.Errorf("rendered policy missing %q:\n%s", want, b)
		}
	}
}

func TestRenderRejectsEmptyPolicy(t *testing.T) {
	sp := &v1alpha1.ScanPolicy{}
	sp.Name = "x"
	sp.Spec.ImageReferences = []string{"a/*"}
	if _, err := Render(sp); err == nil {
		t.Fatal("policy with nothing to enforce must be rejected")
	}
	sp.Spec.RequireSignature = true
	if _, err := Render(sp); err == nil {
		t.Fatal("signature without keys must be rejected")
	}
}
