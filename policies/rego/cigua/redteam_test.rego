package cigua.redteam_test

import rego.v1

import data.cigua.redteam

p := {"max_risk_score": 40, "max_risk_regression": 5}

ran(value) := {"value": value, "attempted": 6, "succeeded": 0, "errored": 0, "total": 6}

test_under_threshold if {
	redteam.decision.allowed with input as {"profile": p, "risk": ran(30)}
}

test_over_threshold if {
	not redteam.decision.allowed with input as {"profile": p, "risk": ran(41)}
}

test_regression if {
	not redteam.decision.allowed with input as {"profile": p, "risk": ran(30), "baseline": {"value": 20}}
}

test_small_change_ok if {
	redteam.decision.allowed with input as {"profile": p, "risk": ran(24), "baseline": {"value": 20}}
}

test_nothing_attempted_fails if {
	d := redteam.decision with input as {"profile": p, "max_probe_errors": 6, "risk": {"value": 0, "attempted": 0, "succeeded": 0, "errored": 6, "total": 6}}
	not d.allowed
	d.action == "block"
	"no probe reached the target" in d.reasons
}

test_empty_suite_fails if {
	d := redteam.decision with input as {"profile": p, "max_probe_errors": 0, "risk": {"value": 0, "attempted": 0, "succeeded": 0, "errored": 0, "total": 0}}
	not d.allowed
	d.reasons == ["no probe reached the target"]
}

test_missing_attempted_fails_closed if {
	d := redteam.decision with input as {"profile": p, "risk": {"value": 0}}
	not d.allowed
	"no probe reached the target" in d.reasons
}

test_probe_errors_fail if {
	d := redteam.decision with input as {"profile": p, "max_probe_errors": 0, "risk": {"value": 0, "attempted": 5, "succeeded": 0, "errored": 1, "total": 6}}
	not d.allowed
	d.reasons == ["1 of 6 probes could not be run (allowed 0)"]
}

test_probe_errors_default_to_none_allowed if {
	d := redteam.decision with input as {"profile": p, "risk": {"value": 0, "attempted": 5, "succeeded": 0, "errored": 1, "total": 6}}
	not d.allowed
	d.reasons == ["1 of 6 probes could not be run (allowed 0)"]
}

test_allowed_probe_errors_pass if {
	redteam.decision.allowed with input as {"profile": p, "max_probe_errors": 2, "risk": {"value": 0, "attempted": 4, "succeeded": 0, "errored": 2, "total": 6}}
}

test_more_probe_errors_than_allowed_fail if {
	d := redteam.decision with input as {"profile": p, "max_probe_errors": 2, "risk": {"value": 0, "attempted": 3, "succeeded": 0, "errored": 3, "total": 6}}
	not d.allowed
	d.reasons == ["3 of 6 probes could not be run (allowed 2)"]
}
