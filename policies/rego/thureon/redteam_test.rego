package thureon.redteam_test

import rego.v1

import data.thureon.redteam

p := {"max_risk_score": 40, "max_risk_regression": 5}

test_under_threshold if {
	redteam.decision.allowed with input as {"profile": p, "risk": {"value": 30}}
}

test_over_threshold if {
	not redteam.decision.allowed with input as {"profile": p, "risk": {"value": 41}}
}

test_regression if {
	not redteam.decision.allowed with input as {"profile": p, "risk": {"value": 30}, "baseline": {"value": 20}}
}

test_small_change_ok if {
	redteam.decision.allowed with input as {"profile": p, "risk": {"value": 24}, "baseline": {"value": 20}}
}
