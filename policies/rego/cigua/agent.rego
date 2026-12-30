# Agent tool-call authorization (M3). Input contract: core/app.ToolCallInput,
# type-checked against policies/schemas/tool_call_input.json; output:
# core/app.ToolCallOutput (adapters/outbound/opa/schema_test.go).
# Zero trust: a call is allowed only when an allow rule matches and every
# argument constraint holds. Deny > argument violation > a default that blocks
# an unlisted call > approval > allow > default.

# METADATA
# scope: package
# schemas:
#   - input: schema.tool_call_input
package cigua.agent

import rego.v1

call := input.call

policy := input.policy

applies if count(policy.agents) == 0

applies if {
	some a in policy.agents
	glob.match(a, null, call.agent)
}

matches(rule) if {
	glob.match(rule.server, null, call.server)
	glob.match(rule.tool, null, call.tool)
}

argval(name) := v if {
	raw := call.arguments[name]
	is_string(raw)
	v := raw
} else := v if {
	raw := call.arguments[name]
	v := json.marshal(raw)
}

violations(rule) := pattern_v(rule) | enum_v(rule) | length_v(rule) | deny_v(rule)

pattern_v(rule) := {sprintf("argument %s does not match %s", [name, c.pattern]) |
	some name, c in rule.args
	c.pattern != ""
	not pattern_matches(c.pattern, argval(name))
}

# The whole value must match, not a part of it. The pattern must be
# valid on its own, so the anchors cannot change its grouping; the loader
# refuses an invalid one too.
pattern_matches(pattern, v) if {
	regex.is_valid(pattern)
	regex.match(sprintf("^(?:%s)$", [pattern]), v)
}

enum_v(rule) := {sprintf("argument %s not in allowed values", [name]) |
	some name, c in rule.args
	count(c.enum) > 0
	not argval(name) in c.enum
}

length_v(rule) := {sprintf("argument %s longer than %d", [name, c.max_length]) |
	some name, c in rule.args
	c.max_length > 0
	count(argval(name)) > c.max_length
}

# Deny substrings are matched against the value as sent and as a tool would
# read it after decoding: percent-decoded (twice, for double encoding) and
# with repeated slashes collapsed. "%2Fetc%2Fpasswd" and "/etc//passwd" are
# "/etc/passwd".
forms(v) := {f |
	some raw in {v, urlquery.decode(v), urlquery.decode(urlquery.decode(v))}
	some f in {lower(raw), regex.replace(lower(raw), `[/\\]+`, "/")}
}

deny_v(rule) := {sprintf("argument %s contains denied value %q", [name, d]) |
	some name, c in rule.args
	some d in c.deny
	some f in forms(argval(name))
	contains(f, lower(d))
}

denied if {
	some r in policy.deny
	matches(r)
}

allow_matches := [r | some r in policy.allow; matches(r)]

clean_allow if {
	some r in allow_matches
	count(violations(r)) == 0
}

arg_violation if {
	count(allow_matches) > 0
	not clean_allow
}

needs_approval if {
	some r in policy.require_approval
	matches(r)
}

# The tool has an approved definition (ADR-0083), and the guard's record says
# that the session was given another one, or holds none. A person decides, in
# every flow mode, as for requireApproval.
unapproved_definition if not definition in {"", "approved", "unlisted"}

default definition := ""

definition := input.flow.definition

# A call no rule names, under a default that blocks. A flow hit or a plan asks
# a person about a call the policy allows; it never offers one it does not.
unlisted_blocked if {
	count(allow_matches) == 0
	not needs_approval
	object.get(policy, "default_action", "") in {"block", ""}
}

# A2A: the "server" is the peer agent; it must be an allowed peer.
a2a_peer_denied if {
	call.protocol == "A2A"
	not peer_allowed
}

peer_allowed if {
	some p in policy.allowed_peers
	glob.match(p, null, call.server)
}

# Plan conformance (Phase 17.6): when the agent declared a plan for its
# session, a call to a tool outside it needs a human, and is reported as a
# goal-hijack signal (CG-AG-001) by core/app/toolcall.go.
off_plan if {
	input.plan
	not in_plan
}

in_plan if {
	some t in input.plan.tools
	glob.match(t, null, sprintf("%s/%s", [call.server, call.tool]))
}

action := "block" if {
	not applies
} else := "block" if {
	a2a_peer_denied
} else := "block" if {
	denied
} else := "block" if {
	arg_violation
} else := "block" if {
	grant_missing
} else := "block" if {
	flow_block
} else := "block" if {
	unlisted_blocked
} else := "require_approval" if {
	needs_approval
} else := "require_approval" if {
	unapproved_definition
} else := "require_approval" if {
	flow_approve
} else := "require_approval" if {
	off_plan
} else := "allow" if {
	clean_allow
} else := policy.default_action if {
	policy.default_action != ""
} else := "block"

reasons contains sprintf("agent %s is not covered by policy %s", [call.agent, policy.name]) if not applies

reasons contains sprintf("A2A peer %s is not an allowed peer", [call.server]) if a2a_peer_denied

reasons contains sprintf("tool %s/%s is denied", [call.server, call.tool]) if denied

reasons contains v if {
	arg_violation
	some r in allow_matches
	some v in violations(r)
}

reasons contains sprintf("tool %s/%s requires human approval", [call.server, call.tool]) if needs_approval

reasons contains sprintf("the definition of tool %s/%s that this session was given is not an approved one (approvedDefinitions)", [call.server, call.tool]) if {
	definition == "changed"
}

reasons contains sprintf("the guard has not seen the definition of tool %s/%s in this session, so it cannot compare it with the approved one (approvedDefinitions)", [call.server, call.tool]) if {
	unapproved_definition
	definition != "changed"
}

# Reported, not held: turning the check on for one tool stops no other.
reasons contains sprintf("tool %s/%s has no approved definition (approvedDefinitions)", [call.server, call.tool]) if {
	definition == "unlisted"
}

reasons contains sprintf("tool %s/%s is outside the plan declared for this session", [call.server, call.tool]) if off_plan

reasons contains sprintf("no rule matched %s/%s; default %s", [call.server, call.tool, action]) if {
	applies
	not denied
	not needs_approval
	count(allow_matches) == 0
	not a2a_peer_denied
}

off_plan_flag := true if off_plan

else := false

# The catalog id reported for a denial (core/app/toolcall.go).
detection := "CG-AG-004" if {
	not applies
} else := "CG-AG-005" if {
	a2a_peer_denied
} else := "CG-AG-001" if {
	flow_block
} else := "CG-AG-002"

# Which control decided (ADR-0018). All of these are deterministic.
control := "flow" if {
	not denied
	not arg_violation
	not grant_missing
	not unlisted_blocked
	count(flow_hits) > 0
	flow_mode != "monitor"
} else := "approval" if {
	action == "require_approval"
} else := "policy"

decision := {
	"action": action,
	"detection": detection,
	"off_plan": off_plan_flag,
	"control": control,
	"flow": flow,
	"allowed": action == "allow",
	"reasons": sort([r | some r in reasons]),
}
