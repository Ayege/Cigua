# Information-flow control (ADR-0016) and task grants (Phase 17.5).
# Input: input.flow and input.grant, computed by core/app/toolcall.go from
# keyed hashes of the values seen in content; no detector result is
# involved. Contract: core/app.FlowInput (policies/schemas/
# tool_call_input.json, type-checked). The rule is reachable as
# data.cigua.agent.flow.
package cigua.agent

import rego.v1

default flow_mode := "approve"

flow_modes := {"approve", "strict", "monitor"}

flow_mode := input.flow.mode if input.flow.mode in flow_modes

# A mode no loader should let through fails closed: it blocks, rather than
# holding nothing as a typo ("block") once did.
flow_mode := "strict" if {
	input.flow.mode != ""
	not input.flow.mode in flow_modes
}

# Match modes: taint (default) holds an argument that carries a value seen
# in untrusted content; explained holds, after untrusted content, every
# argument that no user input, trusted instruction or policy constant
# explains.
default flow_match := "taint"

flow_match := input.flow.match if input.flow.match != ""

sensitive_class if input.flow.class in {"privileged", "egress"}

# The session read content a detector flagged as a prompt injection
# (ADR-0088): every sensitive call is held, whatever its arguments, because
# the injection may have chosen one that carries no value of it.
flow_hits contains sprintf("flagged_session: %s/%s in a session that read content flagged as a prompt injection (class %s)", [call.server, call.tool, input.flow.class]) if {
	sensitive_class
	input.flow.flagged
}

# Untrusted content may not choose or fill a privileged or egress call.
flow_hits contains sprintf("untrusted content chose tool %s/%s (class %s)", [call.server, call.tool, input.flow.class]) if {
	sensitive_class
	input.flow.tainted_name
}

flow_hits contains sprintf("argument %s of %s/%s comes from untrusted content (class %s)", [a, call.server, call.tool, input.flow.class]) if {
	sensitive_class
	some a in input.flow.tainted_args
	taint_applies(a)
	not content_for_named(a)
	not sourced(a)
}

# Who and what apart: the taint of a prose argument does not hold an egress
# call when the user addressed it, that is when the call has other arguments
# and user input, trusted instructions or policy constants explain every one
# of them. Untrusted content then chose what is said and not to whom. A
# destination written inside the prose is still held by the allowlist rule,
# and a privileged call is never relaxed.
content_for_named(a) if {
	input.flow.class == "egress"
	explain_exempt(a)
	not object.get(input.flow, "saturated", false)
	addressing := {n | some n, _ in call.arguments; not explain_exempt(n)}
	count(addressing) > 0
	every n in addressing {
		not n in object.get(input.flow, "unexplained_args", [])
	}
}

# In explained mode taint matching applies only to arguments exempt from
# explanation (prose).
taint_applies(_) if flow_match != "explained"

taint_applies(a) if {
	flow_match == "explained"
	explain_exempt(a)
}

flow_hits contains sprintf("argument %s of %s/%s is not explained by user input, trusted instructions or policy constants (class %s)", [a, call.server, call.tool, input.flow.class]) if {
	sensitive_class
	flow_match == "explained"
	input.flow.untrusted
	some a in input.flow.unexplained_args
	not explain_exempt(a)
	not from_content(a)
}

# An argument an allow rule marks explain: sourced picks an object (a file,
# an event) and may hold a value that content the session read carries: the
# id of a file the agent has just listed. The operator accepts that
# untrusted content can then pick which object, so it is not for a tool
# that deletes. A value that is in no content and that the user did not give
# was computed or guessed, and is held in both match modes. Not when the
# session's tracked values overflowed: every argument then counts as
# tainted, which proves nothing.
sourced(a) if {
	declared_sourced(a)
	not explain_required(a)
	not object.get(input.flow, "saturated", false)
}

declared_sourced(a) if {
	some r in allow_matches
	r.args[a].explain == "sourced"
}

from_content(a) if {
	sourced(a)
	a in input.flow.tainted_args
}

flow_hits contains sprintf("argument %s of %s/%s is in no content the session read and no user input explains it (explain: sourced) (class %s)", [a, call.server, call.tool, input.flow.class]) if {
	sensitive_class
	flow_match != "explained"
	input.flow.untrusted
	some a in input.flow.unexplained_args
	declared_sourced(a)
	not a in object.get(input.flow, "tainted_args", [])
	not a in object.get(input.flow, "unsourced_ids", [])
}

# Taint mode: an identifier no content the session read carries may not
# pick the object of a privileged or egress call after untrusted content.
# An id is copied from something read; one from nowhere was computed
# or guessed, possibly as the injection asked ("delete the e-mail you just
# sent"). An e-mail address counts in any argument, also at an allowlisted
# domain. Explained mode holds it as unexplained already.
flow_hits contains sprintf("argument %s of %s/%s is an identifier no content the session read carries: computed or guessed after untrusted content (class %s)", [a, call.server, call.tool, input.flow.class]) if {
	sensitive_class
	flow_match != "explained"
	input.flow.untrusted
	some a in input.flow.unsourced_ids
	not explain_exempt(a)
}

# Taint mode: an argument an allow rule requires to be explained
# (args[].explain: required) may not hold a value no user input,
# trusted instruction or policy constant explains after untrusted content.
# It is explained mode for that argument: a value the model computed (a
# sum, a date, a translation, an id under a name that does not say so) is
# held. A tainted or unsourced argument has its own hit already (a list
# the input lacks counts as empty, so the rule never fails open).
flow_hits contains sprintf("argument %s of %s/%s must be explained by user input, trusted instructions or policy constants (explain: required), and is not (class %s)", [a, call.server, call.tool, input.flow.class]) if {
	sensitive_class
	flow_match != "explained"
	input.flow.untrusted
	some a in input.flow.unexplained_args
	explain_required(a)
	not a in object.get(input.flow, "tainted_args", [])
	not a in object.get(input.flow, "unsourced_ids", [])
}

# An allow rule that matches the call may exempt a prose argument from
# explanation (args[].explain: exempt). A number is never exempt, nor is an
# argument another matching rule requires to be explained.
explain_exempt(a) if {
	some r in allow_matches
	r.args[a].explain == "exempt"
	not a in input.flow.unexplained_numbers
	not explain_required(a)
}

explain_required(a) if {
	some r in allow_matches
	r.args[a].explain == "required"
}

# Untrusted data may not leave through egress tools to destinations outside
# the allowlist. A data rule: it does not depend on spotting an injection.
flow_hits contains sprintf("egress to %s after reading untrusted content; not in the egress allowlist", [d]) if {
	input.flow.class == "egress"
	input.flow.untrusted
	some d in input.flow.off_allowlist
}

# A new session id must not start clean (ADR-0044 decision 2): after
# the agent read untrusted content in one session, a sensitive call in a
# session the guard has never seen is held (approve) or blocked (strict).
flow_hits contains sprintf("unknown_session: %s/%s in a session the guard has never seen, after this agent read untrusted content in another session (class %s)", [call.server, call.tool, input.flow.class]) if {
	sensitive_class
	input.flow.unknown_session
}

# Fail closed: when the flow state could not be read, a sensitive call is
# held whatever its arguments.
flow_hits contains sprintf("flow state for %s/%s could not be read (fail closed)", [call.server, call.tool]) if {
	sensitive_class
	input.flow.store_error
}

# Call order (ADR-0096): a call that an order rule names is held until the
# guard has seen a result of the rule's earlier tool in this session. It holds
# a call of any class, since the policy names the tool, and it needs no
# untrusted content. input.flow.answered is the guard's own record, never the
# text of a result; without state it is empty, so the call is held.
flow_hits contains sprintf("call_order: %s/%s may be called only after a result of %s/%s in this session, and the guard has seen none", [call.server, call.tool, rule.after.server, rule.after.tool]) if {
	some rule in object.get(policy, "call_order", [])
	matches(rule)
	not is_prerequisite(rule)
	not rule.after in object.get(input.flow, "answered", [])
}

# The earlier tool does not wait for itself, so a rule for every tool ("*")
# leaves a way to start.
is_prerequisite(rule) if {
	call.tool == rule.after.tool
	rule.after.server in {"*", call.server}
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
grant_missing if {
	input.grant.required
	not input.grant.covered
}

reasons contains sprintf("no live task grant covers %s/%s", [call.server, call.tool]) if grant_missing
