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
