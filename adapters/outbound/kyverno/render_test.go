package kyverno

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"

	"github.com/ayege/cigua/api/v1alpha1"
	"github.com/ayege/cigua/core/domain"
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
	for _, want := range []string{`"kind":"ImageValidatingPolicy"`, `"name":"cigua-models"`, `"Deny"`, `"insecureIgnoreTlog":true`,
		`"type":"https://cigua.dev/attestation/scan/v1"`, "extractPayload(image, attestations.att0).passed == true",
		"verifyImageSignatures(image, [attestors.cigua])", `"glob":"registry.example/models/*"`} {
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

// B172: a keyless subject is pinned exactly; a subjectRegExp must match the
// whole certificate subject, since cosign matches it unanchored.
func TestRenderKeylessIdentities(t *testing.T) {
	const issuer = "https://token.actions.githubusercontent.com"
	const subject = "https://github.com/org/repo/.github/workflows/release.yml@refs/heads/main"
	render := func(id v1alpha1.KeylessIdentity) (map[string]any, error) {
		sp := &v1alpha1.ScanPolicy{}
		sp.Name = "models"
		sp.Spec = v1alpha1.ScanPolicySpec{
			ImageReferences:   []string{"registry.example/models/*"},
			RequireSignature:  true,
			KeylessIdentities: []v1alpha1.KeylessIdentity{id},
		}
		p, err := Render(sp)
		if err != nil {
			return nil, err
		}
		ids := p["spec"].(map[string]any)["attestors"].([]any)[0].(map[string]any)["cosign"].(map[string]any)["keyless"].(map[string]any)["identities"].([]any)
		return ids[0].(map[string]any), nil
	}

	got, err := render(v1alpha1.KeylessIdentity{Issuer: issuer, Subject: subject})
	if err != nil {
		t.Fatal(err)
	}
	if got["subject"] != subject || got["issuer"] != issuer || got["subjectRegExp"] != nil {
		t.Fatalf("subject must render as an exact subject: %v", got)
	}

	got, err = render(v1alpha1.KeylessIdentity{Issuer: issuer, SubjectRegExp: `https://github\.com/org/repo/\.github/workflows/release\.yml@refs/(heads/main|tags/v.*)`})
	if err != nil {
		t.Fatal(err)
	}
	re := regexp.MustCompile(got["subjectRegExp"].(string))
	if got["subject"] != nil || !re.MatchString(subject) {
		t.Fatalf("%s must match %q, and no exact subject is set: %v", re, subject, got)
	}
	for _, other := range []string{subject + "-attacker", "https://evil.example/?" + subject} {
		if re.MatchString(other) {
			t.Errorf("%s matches %q", re, other)
		}
	}

	for _, bad := range []v1alpha1.KeylessIdentity{
		{Subject: subject},
		{Issuer: issuer},
		{Issuer: issuer, Subject: subject, SubjectRegExp: ".*"},
		{Issuer: issuer, SubjectRegExp: "(unclosed"},
		{Issuer: issuer, SubjectRegExp: "a)|(?:.*"},
	} {
		if _, err := render(bad); err == nil {
			t.Errorf("identity %+v must be refused", bad)
		}
	}
}
