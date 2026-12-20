# CI / pre-commit gate over scan findings. Input contract:
# core/app.CIGateInput, type-checked against
# policies/schemas/ci_gate_input.json.

# METADATA
# scope: package
# schemas:
#   - input: schema.ci_gate_input
package cigua.ci

import rego.v1

sev := {"unknown": 0, "info": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}

gated contains f if {
	some f in input.findings
	sev[f.severity] >= sev[input.profile.fail_on]
}

# The profile's own rule for a detection decides here as it does in the guard
# (runtime.rego): a disabled one, or one whose action is allow or flag, reports
# and does not stop. Only an action written for the id does this: a rule
# without one holds the default action, which is for detections in traffic.
# fail_on stays the floor, so block on a finding below it changes nothing.
waiver(f) := "disabled" if {
	on_files
	input.profile.rules[f.detection_id].enabled == false
}

waiver(f) := r.action if {
	on_files
	r := input.profile.rules[f.detection_id]
	r.enabled
	r.action_set
	r.action in {"allow", "flag"}
}

# A scan of a live endpoint attacks a model and reports under the ids that the
# guard uses for traffic. A rule that only watches traffic says nothing about
# whether the model may ship with that weakness.
on_files if input.target.kind != "endpoint"

blocking contains f if {
	some f in gated
	not waiver(f)
}

# What a rule took out of the gate is said, so that a passing scan does not
# hide it.
waived contains {"id": f.detection_id, "message": m} if {
	some f in gated
	w := waiver(f)
	m := sprintf("%s %s at %s (%s): rule %s", [f.severity, f.detection_id, f.location, f.source, w])
}

reasons contains sprintf("%s %s at %s (%s)", [f.severity, f.detection_id, f.location, f.source]) if some f in blocking

# Scanners that crash fail the gate: an unscanned artifact is not a clean one.
reasons contains sprintf("scanner %s failed", [s]) if some s in input.failed_scanners

# User-defined custom rules (e.g. custom model rules) live in package
# cigua.custom and add entries to `violations` ({message}).
custom contains v.message if some v in data.cigua.custom.violations

reasons contains sprintf("custom rule: %s", [m]) if some m in custom

allowed if {
	count(custom) == 0
	count(blocking) == 0
	count(input.failed_scanners) == 0
}

default allowed := false

decision := {
	"allowed": allowed,
	"action": gate_action,
	"reasons": sort([r | some r in reasons]),
	"waived": sort([w.message | some w in waived]),
	"waived_ids": sort({w.id | some w in waived}),
}

gate_action := "allow" if allowed

gate_action := "block" if not allowed
