package app

import (
	"context"
	"encoding/json"
	"errors"
	"strings"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

// RuleAdmission decides whether an artifact may be admitted.
const RuleAdmission = "cigua/admission/decision"

// AdmitArtifact verifies signatures and attestations for an artifact and asks
// the admission policy for a decision. In the cluster, generated Kyverno
// policies enforce the same requirements; this use case backs `cigua admit`,
// CI pre-checks and the conformance kit.
type AdmitArtifact struct {
	Signer ports.AttestationSigner
	Policy ports.PolicyDecider
}

// ErrBadDigest is returned for an artifact digest that is not
// "sha256:" followed by 64 lowercase hex characters.
var ErrBadDigest = errors.New("artifact digest must be sha256: followed by 64 lowercase hex characters")

// Admit returns the decision for an artifact digest ("sha256:<hex>"). A
// malformed digest is an error, never a decision: a short or empty hex part
// could match a subject it does not name (B175).
func (uc *AdmitArtifact) Admit(ctx context.Context, digest, kind string, envelopes []domain.Envelope, required []string) (domain.Decision, error) {
	if !validDigest(digest) {
		return domain.Decision{}, ErrBadDigest
	}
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

// validDigest accepts "sha256:" and exactly 64 lowercase hex characters, the
// form OCI registries and in-toto subjects use.
func validDigest(d string) bool {
	algo, hexd, ok := strings.Cut(d, ":")
	if !ok || algo != "sha256" || len(hexd) != 64 {
		return false
	}
	for i := 0; i < len(hexd); i++ {
		if c := hexd[i]; (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}
