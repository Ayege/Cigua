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

# B271: a baseline report from another attack library is not comparable.
test_baseline_from_another_library_fails if {
	d := redteam.decision with input as {"profile": p, "risk": ran(20), "library": "2026.12.1", "baseline": {"value": 20, "library": "2026.11.1"}}
	not d.allowed
	d.reasons == ["the baseline ran attack library 2026.11.1 and this run ran 2026.12.1: the risk scores are not comparable; take a new baseline, or accept the library change"]
}

test_baseline_from_the_same_library_compares if {
	redteam.decision.allowed with input as {"profile": p, "risk": ran(24), "library": "2026.12.1", "baseline": {"value": 20, "library": "2026.12.1"}}
}

test_unversioned_baseline_report_fails if {
	not redteam.decision.allowed with input as {"profile": p, "risk": ran(20), "library": "2026.12.1", "baseline": {"value": 20, "library": "unversioned"}}
}

test_run_without_library_fails_closed if {
	not redteam.decision.allowed with input as {"profile": p, "risk": ran(20), "baseline": {"value": 20, "library": "2026.12.1"}}
}

test_accepted_library_change_still_gates_regressions if {
	redteam.decision.allowed with input as {"profile": p, "risk": ran(24), "library": "2026.12.1", "accept_library_change": true, "baseline": {"value": 20, "library": "2026.11.1"}}
	d := redteam.decision with input as {"profile": p, "risk": ran(30), "library": "2026.12.1", "accept_library_change": true, "baseline": {"value": 20, "library": "2026.11.1"}}
	d.reasons == ["risk score regressed from 20 to 30 (allowed +5)"]
}

test_bare_baseline_score_names_no_library if {
	redteam.decision.allowed with input as {"profile": p, "risk": ran(24), "library": "2026.12.1", "baseline": {"value": 20}}
}

# B325: a baseline report of the same library that ran another probe set
# (another suite, added or changed --probes files) is not comparable either.
run_with(probe_set, baseline_probe_set) := {
	"profile": p, "risk": ran(20), "library": "2026.12.1", "probe_set": probe_set,
	"baseline": {"value": 20, "library": "2026.12.1", "probe_set": baseline_probe_set},
}

test_baseline_with_another_probe_set_fails if {
	d := redteam.decision with input as run_with("sha256:b", "sha256:a")
	not d.allowed
	d.reasons == ["the baseline ran probe set sha256:a and this run ran sha256:b: the risk scores are not comparable; take a new baseline, or accept the change"]
}

test_baseline_with_the_same_probe_set_compares if {
	redteam.decision.allowed with input as run_with("sha256:a", "sha256:a")
}

test_baseline_report_without_probe_set_compares_the_library if {
	redteam.decision.allowed with input as {"profile": p, "risk": ran(20), "library": "2026.12.1", "probe_set": "sha256:a", "baseline": {"value": 20, "library": "2026.12.1"}}
}

test_run_without_probe_set_fails_closed if {
	not redteam.decision.allowed with input as {"profile": p, "risk": ran(20), "library": "2026.12.1", "baseline": {"value": 20, "library": "2026.12.1", "probe_set": "sha256:a"}}
}

test_another_library_is_named_once if {
	d := redteam.decision with input as {"profile": p, "risk": ran(20), "library": "2026.12.1", "probe_set": "sha256:b", "baseline": {"value": 20, "library": "2026.11.1", "probe_set": "sha256:a"}}
	d.reasons == ["the baseline ran attack library 2026.11.1 and this run ran 2026.12.1: the risk scores are not comparable; take a new baseline, or accept the library change"]
}

test_accepted_probe_set_change if {
	redteam.decision.allowed with input as object.union(run_with("sha256:b", "sha256:a"), {"accept_library_change": true})
}
