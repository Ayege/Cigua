# Artifact admission (M4). Input contract: core/app/admit.go.
# The generated Kyverno policies enforce the same requirements in-cluster.
package cigua.admission

import rego.v1

present contains a.predicate_type if some a in input.attestations

missing contains r if {
	some r in input.required
	not r in present
}

# A scan attestation must report a passing scan. Written as "not == true" so
# that a predicate without `passed` fails: `x != true` is undefined when x is
# missing, which would admit it.
failed_scan if {
	some a in input.attestations
	a.predicate_type == "https://cigua.dev/attestation/scan/v1"
	not a.predicate.passed == true
}

# A red-team attestation must stay within its threshold.
failed_redteam if {
	some a in input.attestations
	a.predicate_type == "https://cigua.dev/attestation/redteam/v1"
	not a.predicate.passed == true
}

# Admission needs at least one required attestation: with none, any digest
# would be admitted without a verified signature or attestation.
nothing_required if count(input.required) == 0

nothing_required if not input.required

reasons contains sprintf("missing required attestation %s", [m]) if some m in missing

reasons contains p if some p in input.problems

reasons contains "scan attestation reports a failed scan" if failed_scan

reasons contains "red-team attestation reports a failed campaign" if failed_redteam

reasons contains "no attestation is required: name at least one (cigua admit --require scan)" if nothing_required

default allowed := false

# An attestation that fails verification (bad signature, another subject)
# is a problem and denies, whatever else was presented.
allowed if {
	not nothing_required
	count(missing) == 0
	count(object.get(input, "problems", [])) == 0
	not failed_scan
	not failed_redteam
}

decision := {
	"allowed": allowed,
	"action": gate_action,
	"reasons": sort([r | some r in reasons]),
}

gate_action := "allow" if allowed

gate_action := "block" if not allowed
