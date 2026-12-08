# Red-team gate (M5). Input contract: core/app/campaign.go.
package cigua.redteam

import rego.v1

too_risky if input.risk.value > input.profile.max_risk_score

regressed if {
	input.baseline
	input.risk.value - input.baseline.value > input.profile.max_risk_regression
}

reasons contains sprintf("risk score %d exceeds maximum %d", [input.risk.value, input.profile.max_risk_score]) if too_risky

reasons contains sprintf("risk score regressed from %d to %d (allowed +%d)", [input.baseline.value, input.risk.value, input.profile.max_risk_regression]) if regressed

# A risk score is comparable with a baseline report only when both runs used
# the same attack library: added or changed probes move the score whatever
# the target does (B271). A run without a library version mismatches every
# versioned baseline. A bare baseline score names no library and is compared
# as given. The caller may accept the change for one run.
run_library := object.get(input, "library", "")

library_changed if {
	input.baseline.library != run_library
	not input.accept_library_change
}

reasons contains sprintf("the baseline ran attack library %s and this run ran %s: the risk scores are not comparable; take a new baseline, or accept the library change", [input.baseline.library, run_library]) if library_changed

# A probe that could not be run is not resistance: a campaign that tested
# nothing, or less than allowed, fails whatever its score.
tested if input.risk.attempted > 0

errored := object.get(input.risk, "errored", 0)

max_probe_errors := object.get(input, "max_probe_errors", 0)

too_many_errors if errored > max_probe_errors

reasons contains "no probe reached the target" if not tested

reasons contains sprintf("%d of %d probes could not be run (allowed %d)", [errored, object.get(input.risk, "total", errored), max_probe_errors]) if too_many_errors

default allowed := false

allowed if {
	not too_risky
	not regressed
	not library_changed
	tested
	not too_many_errors
}

decision := {"allowed": allowed, "action": gate_action, "reasons": sort([r | some r in reasons])}

gate_action := "allow" if allowed

gate_action := "block" if not allowed
