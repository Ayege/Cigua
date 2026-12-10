package cigua.admission_test

import rego.v1

import data.cigua.admission

scan := "https://cigua.dev/attestation/scan/v1"

oms := "https://model_signing/signature/v1.0"

test_all_present_passes if {
	admission.decision.allowed with input as {"required": [scan, oms], "problems": [], "attestations": [{"predicate_type": scan, "predicate": {"passed": true}}, {"predicate_type": oms, "predicate": {}}]}
}

test_missing_signature_denies if {
	not admission.decision.allowed with input as {"required": [scan, oms], "problems": [], "attestations": [{"predicate_type": scan, "predicate": {"passed": true}}]}
}

test_failed_scan_denies if {
	not admission.decision.allowed with input as {"required": [scan], "problems": [], "attestations": [{"predicate_type": scan, "predicate": {"passed": false}}]}
}

# B169: a scan attestation without `passed` is not a passing scan.
test_scan_without_passed_denies if {
	not admission.decision.allowed with input as {"required": [scan], "problems": [], "attestations": [{"predicate_type": scan, "predicate": {}}]}
}

test_redteam_without_passed_denies if {
	not admission.decision.allowed with input as {"required": [scan], "problems": [], "attestations": [{"predicate_type": scan, "predicate": {"passed": true}}, {"predicate_type": "https://cigua.dev/attestation/redteam/v1", "predicate": {}}]}
}

# B169: with nothing required, nothing would be checked.
test_nothing_required_denies if {
	d := admission.decision with input as {"required": [], "problems": [], "attestations": []}
	not d.allowed
	some r in d.reasons
	contains(r, "no attestation is required")
}

# B169: an attestation that fails verification denies.
test_problem_denies if {
	not admission.decision.allowed with input as {"required": [scan], "problems": ["attestation 1: signature: unknown key"], "attestations": [{"predicate_type": scan, "predicate": {"passed": true}}]}
}

# B395: a list that is missing or null is empty. Go marshals a nil slice as
# null, and count(null) is undefined, so every artifact was denied without
# a reason.
test_null_lists_are_empty if {
	admission.decision.allowed with input as {"required": [scan], "problems": null, "attestations": [{"predicate_type": scan, "predicate": {"passed": true}}]}
	admission.decision.allowed with input as {"required": [scan], "attestations": [{"predicate_type": scan, "predicate": {"passed": true}}]}
}

test_null_requirement_denies if {
	every required in [null, false, "scan", {}] {
		d := admission.decision with input as {"required": required, "problems": [], "attestations": [{"predicate_type": scan, "predicate": {"passed": true}}]}
		not d.allowed
		some r in d.reasons
		contains(r, "no attestation is required")
	}
}

test_problems_not_a_list_denies if {
	every problems in [false, "unknown key", {"a": 1}] {
		d := admission.decision with input as {"required": [scan], "problems": problems, "attestations": [{"predicate_type": scan, "predicate": {"passed": true}}]}
		not d.allowed
		some r in d.reasons
		contains(r, "problems is not a list")
	}
}
