// Package kyverno renders ScanPolicy resources into Kyverno policies.
// Users declare intent once (ScanPolicy); Cigua generates the admission
// policy, so nobody hand-writes Kyverno and CI and admission stay in sync.
//
// Target: Kyverno >= 1.20 ImageValidatingPolicy (policies.kyverno.io/v1, CEL).
// Kyverno 1.20 no longer accepts legacy kyverno.io/v1 ClusterPolicy objects.
package kyverno

import (
	"fmt"
	"regexp"
	"strings"

	"k8s.io/apimachinery/pkg/runtime/schema"

	"github.com/ayege/cigua/api/v1alpha1"
	"github.com/ayege/cigua/core/domain"
)

// ManagedByLabel marks generated policies.
const ManagedByLabel = "app.kubernetes.io/managed-by"

// PolicyGVK is the generated policy kind.
var PolicyGVK = schema.GroupVersionKind{Group: "policies.kyverno.io", Version: "v1", Kind: "ImageValidatingPolicy"}

// PolicyName is the generated policy name.
func PolicyName(sp *v1alpha1.ScanPolicy) string { return "cigua-" + sp.Name }

const attestorName = "cigua"

// Render returns the ImageValidatingPolicy for a ScanPolicy as an
// unstructured object (map) ready to create or print as YAML.
func Render(sp *v1alpha1.ScanPolicy) (map[string]any, error) {
	s := sp.Spec
	if len(s.ImageReferences) == 0 {
		return nil, fmt.Errorf("scanpolicy %s: imageReferences required", sp.Name)
	}
	if !s.RequireSignature && len(s.RequiredAttestations) == 0 {
		return nil, fmt.Errorf("scanpolicy %s: nothing to enforce (requireSignature or requiredAttestations)", sp.Name)
	}
	attestor, err := cosignAttestor(s)
	if err != nil {
		return nil, fmt.Errorf("scanpolicy %s: %w", sp.Name, err)
	}
	var refs []any
	for _, r := range s.ImageReferences {
		refs = append(refs, map[string]any{"glob": r})
	}
	const imgs = "images.containers"
	var validations, attestations []any
	if s.RequireSignature {
		validations = append(validations, map[string]any{
			"expression": fmt.Sprintf("%s.map(image, verifyImageSignatures(image, [attestors.%s])).all(e, e > 0)", imgs, attestorName),
			"message":    "image is not signed by a trusted Cigua/cosign key",
			"reason":     "Forbidden",
		})
	}
	for i, pt := range s.RequiredAttestations {
		name := fmt.Sprintf("att%d", i)
		attestations = append(attestations, map[string]any{"name": name, "intoto": map[string]any{"type": pt}})
		validations = append(validations, map[string]any{
			"expression": fmt.Sprintf("%s.map(image, verifyAttestationSignatures(image, attestations.%s, [attestors.%s])).all(e, e > 0)", imgs, name, attestorName),
			"message":    "missing or unsigned attestation " + pt,
			"reason":     "Forbidden",
		})
		if pt == domain.PredicateScan || pt == domain.PredicateRedTeam {
			validations = append(validations, map[string]any{
				"expression": fmt.Sprintf("%s.map(image, extractPayload(image, attestations.%s).passed == true).all(e, e)", imgs, name),
				"message":    "attestation " + pt + " reports a failed check",
				"reason":     "Forbidden",
			})
		}
	}
	action := "Deny"
	if s.Mode == "Audit" {
		action = "Audit"
	}
	constraints := map[string]any{
		"resourceRules": []any{map[string]any{
			"apiGroups": []any{""}, "apiVersions": []any{"v1"},
			"operations": []any{"CREATE", "UPDATE"}, "resources": []any{"pods"},
		}},
	}
	if len(s.Namespaces) > 0 {
		constraints["namespaceSelector"] = map[string]any{"matchExpressions": []any{map[string]any{
			"key": "kubernetes.io/metadata.name", "operator": "In", "values": toAny(s.Namespaces),
		}}}
	} else {
		constraints["namespaceSelector"] = map[string]any{"matchExpressions": []any{map[string]any{
			"key": "kubernetes.io/metadata.name", "operator": "NotIn", "values": []any{"kube-system", "kyverno", "cigua-system"},
		}}}
	}
	spec := map[string]any{
		"validationActions":    []any{action},
		"failurePolicy":        "Fail",
		"webhookConfiguration": map[string]any{"timeoutSeconds": int64(30)},
		"matchConstraints":     constraints,
		"matchImageReferences": refs,
		"attestors":            []any{attestor},
		"validations":          validations,
	}
	if len(attestations) > 0 {
		spec["attestations"] = attestations
	}
	if s.AllowInsecureRegistry {
		spec["credentials"] = map[string]any{"allowInsecureRegistry": true}
	}
	return map[string]any{
		"apiVersion": PolicyGVK.GroupVersion().String(),
		"kind":       PolicyGVK.Kind,
		"metadata": map[string]any{
			"name":   PolicyName(sp),
			"labels": map[string]any{ManagedByLabel: "cigua"},
			"annotations": map[string]any{
				"cigua.dev/source":          "ScanPolicy/" + sp.Name,
				"policies.kyverno.io/title": "Cigua supply-chain admission: " + sp.Name,
				"policies.kyverno.io/description": "Generated from ScanPolicy " + sp.Name +
					". Requires signatures and passing Cigua attestations for " + strings.Join(s.ImageReferences, ", ") + ".",
			},
		},
		"spec": spec,
	}, nil
}

func cosignAttestor(s v1alpha1.ScanPolicySpec) (map[string]any, error) {
	cosign := map[string]any{}
	switch {
	case len(s.PublicKeys) > 0:
		if len(s.PublicKeys) > 1 {
			return nil, fmt.Errorf("one public key per ScanPolicy is supported; split into several ScanPolicies")
		}
		cosign["key"] = map[string]any{"data": strings.TrimSpace(s.PublicKeys[0]) + "\n"}
		if !s.TransparencyLog {
			cosign["ctlog"] = map[string]any{"insecureIgnoreTlog": true, "insecureIgnoreSCT": true}
		}
	case len(s.KeylessIdentities) > 0:
		var ids []any
		for _, id := range s.KeylessIdentities {
			rendered, err := keylessIdentity(id)
			if err != nil {
				return nil, err
			}
			ids = append(ids, rendered)
		}
		cosign["keyless"] = map[string]any{"identities": ids}
		cosign["ctlog"] = map[string]any{"url": "https://rekor.sigstore.dev"}
	default:
		return nil, fmt.Errorf("publicKeys or keylessIdentities required")
	}
	return map[string]any{"name": attestorName, "cosign": cosign}, nil
}

// keylessIdentity pins a signer by its exact issuer and either its exact
// subject or a regexp over the whole subject (B172).
func keylessIdentity(id v1alpha1.KeylessIdentity) (map[string]any, error) {
	switch {
	case id.Issuer == "":
		return nil, fmt.Errorf("keyless identity: issuer is required")
	case (id.Subject == "") == (id.SubjectRegExp == ""):
		return nil, fmt.Errorf("keyless identity: set exactly one of subject (exact) or subjectRegExp")
	case id.Subject != "":
		return map[string]any{"issuer": id.Issuer, "subject": id.Subject}, nil
	}
	// The pattern must compile on its own, so wrapping it cannot change its
	// grouping. cosign matches subjectRegExp unanchored: without the anchors,
	// a pattern for org/repo would also admit org/repo-evil or a branch
	// named main-x.
	if _, err := regexp.Compile(id.SubjectRegExp); err != nil {
		return nil, fmt.Errorf("keyless identity subjectRegExp %q: %w", id.SubjectRegExp, err)
	}
	return map[string]any{"issuer": id.Issuer, "subjectRegExp": "^(?:" + id.SubjectRegExp + ")$"}, nil
}

func toAny(ss []string) []any {
	out := make([]any, len(ss))
	for i, s := range ss {
		out[i] = s
	}
	return out
}
