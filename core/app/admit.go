package app

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/thureon/thureon/core/domain"
	"github.com/thureon/thureon/core/ports"
)

// RuleAdmission decides whether an artifact may be admitted.
const RuleAdmission = "thureon/admission/decision"

// AdmitArtifact verifies signatures and attestations for an artifact and asks
// the admission policy for a decision. In the cluster, generated Kyverno
// policies enforce the same requirements; this use case backs `thureon admit`,
// CI pre-checks and the conformance kit.
type AdmitArtifact struct {
	Signer ports.AttestationSigner
	Policy ports.PolicyDecider
}

// Admit returns the decision for an artifact digest ("sha256:<hex>").
func (uc *AdmitArtifact) Admit(ctx context.Context, digest, kind string, envelopes []domain.Envelope, required []string) (domain.Decision, error) {
	algo, hexd, _ := strings.Cut(digest, ":")
	var atts []any
	var problems []any
	for i, env := range envelopes {
		st, err := uc.Signer.Verify(ctx, env)
		if err != nil {
			problems = append(problems, "attestation "+itoa(i)+": signature: "+err.Error())
			continue
		}
		if !subjectMatches(st.Subjects, algo, hexd) {
			problems = append(problems, "attestation "+itoa(i)+": subject does not match "+digest)
			continue
		}
		pred := map[string]any{}
		if st.Predicate != nil {
			// Round-trip to plain JSON types for Rego.
			b, _ := json.Marshal(st.Predicate)
			_ = json.Unmarshal(b, &pred)
		}
		atts = append(atts, map[string]any{"predicate_type": st.PredicateType, "predicate": pred})
	}
	return uc.Policy.Decide(ctx, RuleAdmission, map[string]any{
		"artifact":     map[string]any{"digest": digest, "kind": kind},
		"attestations": atts,
		"problems":     problems,
		"required":     stringsToAny(required),
	})
}

func subjectMatches(subs []domain.Subject, algo, hexd string) bool {
	for _, s := range subs {
		if s.Digest[algo] == hexd {
			return true
		}
	}
	return false
}
