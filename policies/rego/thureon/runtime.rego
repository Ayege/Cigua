# Runtime verdict: combine detections with the SecurityProfile into an action.
# Input contract: core/app/inspect.go (RuleRuntimeDecision).
package thureon.runtime

import rego.v1

order := {"allow": 0, "flag": 1, "redact": 2, "require_approval": 3, "block": 4}

names := ["allow", "flag", "redact", "require_approval", "block"]

rule(id) := r if {
	r := input.profile.rules[id]
} else := {"enabled": true, "action": input.profile.default_action, "threshold": 0.5}

# A detection "fires" when its rule is enabled and its score reaches the threshold.
fired contains d.id if {
	some d in input.detections
	r := rule(d.id)
	r.enabled
	d.score >= r.threshold
}

fired_actions contains rule(id).action if some id in fired

failure_block if {
	count(input.failed_detectors) > 0
	input.profile.failure_mode == "closed"
}

failure_flag if {
	count(input.failed_detectors) > 0
	input.profile.failure_mode != "closed"
}

# Size must not buy a fail-open (T129): content larger than one inspection
# window that a detector could not finish is blocked, whatever the failure
# mode. Otherwise padding a prompt past a detector's deadline disables it.
oversize_failure if {
	count(input.failed_detectors) > 0
	input.content.bytes > input.content.window_bytes
}

candidate contains a if some a in fired_actions

candidate contains "block" if oversize_failure

candidate contains "block" if failure_block

candidate contains "flag" if failure_flag

candidate contains "allow"

action := names[max({order[a] | some a in candidate})]

reasons contains sprintf("%s fired (action %s)", [id, rule(id).action]) if some id in fired

reasons contains sprintf("detector(s) failed with failure mode closed: %v", [input.failed_detectors]) if failure_block

reasons contains sprintf("detector(s) failed with failure mode open: %v", [input.failed_detectors]) if failure_flag

reasons contains sprintf("detector(s) %v could not inspect %d bytes of content; oversized content fails closed", [input.failed_detectors, input.content.bytes]) if oversize_failure

decision := {
	"action": action,
	"allowed": action != "block",
	"reasons": sort([r | some r in reasons]),
	"fired": sort([id | some id in fired]),
}
