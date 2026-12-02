# Information-flow control (ADR-0016) and task grants (Phase 17.5).
# Input: input.flow and input.grant, computed by core/app/toolcall.go from
# hashes of untrusted content; no detector result is involved.
# The rule is reachable as data.thureon.agent.flow.
package thureon.agent

import rego.v1

flow_input := object.get(input, "flow", {})

flow_mode := object.get(flow_input, "mode", "approve")

sensitive_class if flow_input.class in {"privileged", "egress"}

# Untrusted content may not choose or fill a privileged or egress call.
flow_hits contains sprintf("untrusted content chose tool %s/%s (class %s)", [call.server, call.tool, flow_input.class]) if {
	sensitive_class
	flow_input.tainted_name
}

flow_hits contains sprintf("argument %s of %s/%s comes from untrusted content (class %s)", [a, call.server, call.tool, flow_input.class]) if {
	sensitive_class
	some a in flow_input.tainted_args
}

# Untrusted data may not leave through egress tools to destinations outside
# the allowlist. A data rule: it does not depend on spotting an injection.
flow_hits contains sprintf("egress to %s after reading untrusted content; not in the egress allowlist", [d]) if {
	flow_input.class == "egress"
	flow_input.untrusted
	some d in flow_input.off_allowlist
}

flow := {"mode": flow_mode, "hits": sort([h | some h in flow_hits])}

flow_block if {
	count(flow_hits) > 0
	flow_mode == "strict"
}

flow_approve if {
	count(flow_hits) > 0
	flow_mode == "approve"
}

reasons contains sprintf("flow control: %s", [h]) if some h in flow_hits

# Task grants: with requireGrant, a call no live grant covers is denied.
grant_input := object.get(input, "grant", {})

grant_missing if {
	grant_input.required
	not grant_input.covered
}

reasons contains sprintf("no live task grant covers %s/%s", [call.server, call.tool]) if grant_missing
