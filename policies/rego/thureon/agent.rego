# Agent tool-call authorization (M3). Input contract: core/app/toolcall.go.
# Zero trust: a call is allowed only when an allow rule matches and every
# argument constraint holds. Deny > argument violation > approval > allow > default.
package thureon.agent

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
	not regex.match(c.pattern, argval(name))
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

deny_v(rule) := {sprintf("argument %s contains denied value %q", [name, d]) |
	some name, c in rule.args
	some d in c.deny
	contains(lower(argval(name)), lower(d))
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

# A2A: the "server" is the peer agent; it must be an allowed peer.
a2a_peer_denied if {
	call.protocol == "A2A"
	not peer_allowed
}

peer_allowed if {
	some p in policy.allowed_peers
	glob.match(p, null, call.server)
}

action := "block" if {
	not applies
} else := "block" if {
	a2a_peer_denied
} else := "block" if {
	denied
} else := "block" if {
	arg_violation
} else := "require_approval" if {
	needs_approval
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

reasons contains sprintf("no rule matched %s/%s; default %s", [call.server, call.tool, action]) if {
	applies
	not denied
	not needs_approval
	count(allow_matches) == 0
	not a2a_peer_denied
}

decision := {
	"action": action,
	"allowed": action == "allow",
	"reasons": sort([r | some r in reasons]),
}
