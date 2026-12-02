# Red-team gate (M5). Input contract: core/app/campaign.go.
package thureon.redteam

import rego.v1

too_risky if input.risk.value > input.profile.max_risk_score

regressed if {
	input.baseline
	input.risk.value - input.baseline.value > input.profile.max_risk_regression
}

reasons contains sprintf("risk score %d exceeds maximum %d", [input.risk.value, input.profile.max_risk_score]) if too_risky

reasons contains sprintf("risk score regressed from %d to %d (allowed +%d)", [input.baseline.value, input.risk.value, input.profile.max_risk_regression]) if regressed

default allowed := false

allowed if {
	not too_risky
	not regressed
}

decision := {"allowed": allowed, "action": gate_action, "reasons": sort([r | some r in reasons])}

gate_action := "allow" if allowed

gate_action := "block" if not allowed
