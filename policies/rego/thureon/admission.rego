# Artifact admission (M4). Input contract: core/app/admit.go.
# The generated Kyverno policies enforce the same requirements in-cluster.
package thureon.admission

import rego.v1

present contains a.predicate_type if some a in input.attestations

missing contains r if {
	some r in input.required
	not r in present
}

# A scan attestation must report a passing scan.
failed_scan if {
	some a in input.attestations
	a.predicate_type == "https://thureon.dev/attestation/scan/v1"
	a.predicate.passed != true
}

# A red-team attestation must stay within its threshold.
failed_redteam if {
	some a in input.attestations
	a.predicate_type == "https://thureon.dev/attestation/redteam/v1"
	a.predicate.passed != true
}

reasons contains sprintf("missing required attestation %s", [m]) if some m in missing

reasons contains p if some p in input.problems

reasons contains "scan attestation reports a failed scan" if failed_scan

reasons contains "red-team attestation reports a failed campaign" if failed_redteam

default allowed := false

allowed if {
	count(missing) == 0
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
