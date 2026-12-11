package app

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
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
	if !domain.ValidDigest(digest) {
		return domain.Decision{}, ErrBadDigest
	}
	algo, hexd, _ := strings.Cut(digest, ":")
	// Empty lists, never nil: a nil slice reaches Rego as null (B395).
	in := AdmissionInput{Artifact: ArtifactInput{Digest: digest, Kind: kind}, Attestations: []AttestationInput{},
		Problems: []string{}, Required: list(required)}
	for i, env := range envelopes {
		st, err := uc.Signer.Verify(ctx, env)
		if err != nil {
			in.Problems = append(in.Problems, "attestation "+strconv.Itoa(i)+": signature: "+err.Error())
			continue
		}
		if !subjectMatches(st.Subjects, algo, hexd) {
			in.Problems = append(in.Problems, "attestation "+strconv.Itoa(i)+": subject does not match "+digest)
			continue
		}
		pred := map[string]any{}
		if st.Predicate != nil {
			// Round-trip to plain JSON types for Rego.
			b, _ := json.Marshal(st.Predicate)
			_ = json.Unmarshal(b, &pred)
		}
		in.Attestations = append(in.Attestations, AttestationInput{PredicateType: st.PredicateType, Predicate: pred})
	}
	input, err := inputMap(in)
	if err != nil {
		return domain.Decision{}, err
	}
	return uc.Policy.Decide(ctx, RuleAdmission, input)
}

func subjectMatches(subs []domain.Subject, algo, hexd string) bool {
	for _, s := range subs {
		if s.Digest[algo] == hexd {
			return true
		}
	}
	return false
}
