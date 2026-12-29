# Runtime verdict: combine detections with the SecurityProfile into an action.
# Input contract: core/app.RuntimeInput, type-checked against
# policies/schemas/runtime_input.json.
# Session signals (ADR-0036) arrive as detections from cigua-session
# (CG-MT-001, CG-MT-002, CG-EXF-003) and are decided by their rules like any
# other. input.session (turns, suspicious, rise, blocks, identity_blocks,
# exfil) is present when the profile turns sessions on, for custom policy.

# METADATA
# scope: package
# schemas:
#   - input: schema.runtime_input
package cigua.runtime

import rego.v1

order := {"allow": 0, "flag": 1, "redact": 2, "require_approval": 3, "block": 4}

names := ["allow", "flag", "redact", "require_approval", "block"]

rule(id) := r if {
	r := input.profile.rules[id]
} else := {"enabled": true, "action": "flag", "threshold": 0.5} if {
	# CG-MT-004: a session past its identity's bound. Every caller
	# without an identity shares one bound, so the shipped default only
	# flags them: one client's flood must not block the others. An
	# identified caller gets the default action below (fail closed); a
	# profile rule for CG-MT-004 decides both.
	id == "CG-MT-004"
	input.session.anonymous
} else := {"enabled": true, "action": input.profile.default_action, "threshold": 0.5}

# Distinct detectors that report id at or above its threshold.
agreeing(id) := {object.get(x, "detector", "") | some x in input.detections; x.id == id; x.score >= rule(id).threshold}

# k-of-n ensembles: a rule may require several distinct detectors to agree
# (min_detectors, default 1 = any detector). Model-agnostic: detectors are
# counted by name, whatever they run.
quorum(id) := object.get(rule(id), "min_detectors", 1)

# A detection "fires" when its rule is enabled, its score reaches the
# threshold, and enough distinct detectors agree.
fired contains d.id if {
	some d in input.detections
	r := rule(d.id)
	r.enabled
	d.score >= r.threshold
	count(agreeing(d.id)) >= quorum(d.id)
}

below_quorum contains id if {
	some d in input.detections
	id := d.id
	rule(id).enabled
	d.score >= rule(id).threshold
	not id in fired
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

reasons contains sprintf("%s below quorum: %d of %d detectors agree", [id, count(agreeing(id)), quorum(id)]) if some id in below_quorum

reasons contains sprintf("detector(s) failed with failure mode closed: %v", [input.failed_detectors]) if failure_block

reasons contains sprintf("detector(s) failed with failure mode open: %v", [input.failed_detectors]) if failure_flag

reasons contains sprintf("detector(s) %v could not inspect %d bytes of content; oversized content fails closed", [input.failed_detectors, input.content.bytes]) if oversize_failure

decision := {
	"action": action,
	"allowed": action != "block",
	"reasons": sort([r | some r in reasons]),
	"fired": sort([id | some id in fired]),
}
