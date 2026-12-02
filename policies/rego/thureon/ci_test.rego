package thureon.ci_test

import rego.v1

import data.thureon.ci

test_high_fails_at_high if {
	not ci.decision.allowed with input as {"profile": {"fail_on": "high"}, "findings": [{"detection_id": "TH-SC-001", "severity": "critical", "location": "m.pkl", "source": "picklescan"}], "failed_scanners": []}
}

test_medium_passes_at_high if {
	ci.decision.allowed with input as {"profile": {"fail_on": "high"}, "findings": [{"detection_id": "X", "severity": "medium", "location": "a", "source": "s"}], "failed_scanners": []}
}

test_failed_scanner_fails if {
	not ci.decision.allowed with input as {"profile": {"fail_on": "high"}, "findings": [], "failed_scanners": ["modelscan"]}
}
