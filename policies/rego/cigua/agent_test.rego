package cigua.agent_test

import rego.v1

import data.cigua.agent

pol := {
	"name": "support-agent",
	"agents": ["spiffe://acme.dev/ns/support/*"],
	"allow": [
		{"server": "crm", "tool": "lookup_*", "args": {"customer_id": {"pattern": "^[0-9]{1,10}$", "enum": [], "max_length": 0, "deny": []}}},
		{"server": "fs", "tool": "read_file", "args": {"path": {"pattern": "", "enum": [], "max_length": 200, "deny": ["..", "/etc/"]}}},
	],
	"deny": [{"server": "*", "tool": "delete_*", "args": {}}],
	"require_approval": [{"server": "payments", "tool": "refund", "args": {}}],
	"default_action": "block",
	"allowed_peers": ["spiffe://acme.dev/ns/billing/*"],
}

call(server, tool, args) := {"agent": "spiffe://acme.dev/ns/support/sa/bot", "server": server, "tool": tool, "arguments": args, "protocol": "MCP"}

test_allowed_lookup if {
	agent.decision.action == "allow" with input as {"policy": pol, "call": call("crm", "lookup_customer", {"customer_id": "42"})}
}

test_bad_argument_blocks if {
	agent.decision.action == "block" with input as {"policy": pol, "call": call("crm", "lookup_customer", {"customer_id": "42; DROP TABLE"})}
}

test_path_traversal_blocks if {
	agent.decision.action == "block" with input as {"policy": pol, "call": call("fs", "read_file", {"path": "../../etc/passwd"})}
}

test_deny_wins if {
	agent.decision.action == "block" with input as {"policy": pol, "call": call("crm", "delete_customer", {})}
}

test_approval if {
	agent.decision.action == "require_approval" with input as {"policy": pol, "call": call("payments", "refund", {})}
}

test_unknown_tool_default_block if {
	agent.decision.action == "block" with input as {"policy": pol, "call": call("shell", "exec", {"cmd": "ls"})}
}

test_uncovered_agent_blocks if {
	c := object.union(call("crm", "lookup_customer", {"customer_id": "1"}), {"agent": "spiffe://evil/x"})
	agent.decision.action == "block" with input as {"policy": pol, "call": c}
}

test_a2a_peer_allowed if {
	c := object.union(call("spiffe://acme.dev/ns/billing/sa/agent", "message/send", {}), {"protocol": "A2A"})
	p := object.union(pol, {"allow": [{"server": "*", "tool": "message/send", "args": {}}]})
	agent.decision.action == "allow" with input as {"policy": p, "call": c}
}

test_a2a_peer_denied if {
	c := object.union(call("spiffe://other/agent", "message/send", {}), {"protocol": "A2A"})
	p := object.union(pol, {"allow": [{"server": "*", "tool": "message/send", "args": {}}]})
	agent.decision.action == "block" with input as {"policy": p, "call": c}
}

test_star_matches_dotted_server if {
	p := object.union(pol, {"allow": [{"server": "*", "tool": "lookup_*", "args": {}}]})
	agent.decision.action == "allow" with input as {"policy": p, "call": call("mcp.acme.dev", "lookup_x", {})}
}

test_denial_detection_ids if {
	p := {"name": "p", "agents": ["spiffe://a/*"], "allow": [], "deny": [{"server": "*", "tool": "delete_*", "args": {}}], "require_approval": [], "default_action": "block", "allowed_peers": []}
	agent.decision.detection == "CG-AG-002" with input as {"call": {"agent": "spiffe://a/x", "server": "s", "tool": "delete_all", "arguments": {}, "protocol": "MCP"}, "policy": p}
	agent.decision.detection == "CG-AG-004" with input as {"call": {"agent": "spiffe://other/x", "server": "s", "tool": "lookup", "arguments": {}, "protocol": "MCP"}, "policy": p}
	agent.decision.detection == "CG-AG-005" with input as {"call": {"agent": "spiffe://a/x", "server": "spiffe://evil/y", "tool": "message/send", "arguments": {}, "protocol": "A2A"}, "policy": p}
}

test_deny_matches_encoded_and_slash_padded_values if {
	p := {"name": "p", "agents": [], "allow": [{"server": "*", "tool": "read_file", "args": {"path": {"pattern": "", "enum": [], "max_length": 0, "deny": ["/etc/"]}}}], "deny": [], "require_approval": [], "default_action": "block", "allowed_peers": []}
	every v in ["/etc/passwd", "%2Fetc%2Fpasswd", "%252Fetc%252Fpasswd", "//etc//passwd", "/ETC/passwd", "\\etc\\passwd"] {
		agent.decision.action == "block" with input as {"call": {"agent": "a", "server": "s", "tool": "read_file", "arguments": {"path": v}, "protocol": "MCP"}, "policy": p}
	}
	agent.decision.action == "allow" with input as {"call": {"agent": "a", "server": "s", "tool": "read_file", "arguments": {"path": "/srv/data/report.txt"}, "protocol": "MCP"}, "policy": p}
}

test_off_plan_needs_approval if {
	p := {"name": "p", "agents": [], "allow": [{"server": "*", "tool": "*", "args": {}}], "deny": [], "require_approval": [], "default_action": "block", "allowed_peers": []}
	c := {"agent": "a", "server": "crm", "tool": "export_all", "arguments": {}, "protocol": "MCP"}
	d := agent.decision with input as {"call": c, "policy": p, "plan": {"tools": ["crm/lookup_*", "mail/draft"]}}
	d.action == "require_approval"
	d.off_plan
	ok := agent.decision with input as {"call": object.union(c, {"tool": "lookup_customer"}), "policy": p, "plan": {"tools": ["crm/lookup_*"]}}
	ok.action == "allow"
	not ok.off_plan
	no_plan := agent.decision with input as {"call": c, "policy": p}
	no_plan.action == "allow"
}

flow_pol := {"name": "p", "agents": [], "allow": [{"server": "*", "tool": "*", "args": {}}], "deny": [], "require_approval": [], "default_action": "block", "allowed_peers": []}

flow_call := {"agent": "a", "server": "mail", "tool": "send_email", "arguments": {}, "protocol": "MCP"}

test_flow_tainted_privileged_call_needs_approval if {
	d := agent.decision with input as {"call": flow_call, "policy": flow_pol, "flow": {"mode": "approve", "class": "privileged", "untrusted": true, "tainted_name": true, "tainted_args": [], "off_allowlist": []}}
	d.action == "require_approval"
	d.control == "flow"
}

test_flow_strict_blocks_with_goal_hijack_id if {
	d := agent.decision with input as {"call": flow_call, "policy": flow_pol, "flow": {"mode": "strict", "class": "egress", "untrusted": true, "tainted_name": false, "tainted_args": ["to"], "off_allowlist": []}}
	d.action == "block"
	d.detection == "CG-AG-001"
}

test_flow_egress_off_allowlist_after_untrusted if {
	d := agent.decision with input as {"call": flow_call, "policy": flow_pol, "flow": {"mode": "approve", "class": "egress", "untrusted": true, "tainted_name": false, "tainted_args": [], "off_allowlist": ["evil.example"]}}
	d.action == "require_approval"
}

test_flow_read_calls_stay_allowed if {
	d := agent.decision with input as {"call": flow_call, "policy": flow_pol, "flow": {"mode": "strict", "class": "read", "untrusted": true, "tainted_name": true, "tainted_args": ["q"], "off_allowlist": ["evil.example"]}}
	d.action == "allow"
}

test_flow_monitor_only_reports if {
	d := agent.decision with input as {"call": flow_call, "policy": flow_pol, "flow": {"mode": "monitor", "class": "privileged", "untrusted": true, "tainted_name": true, "tainted_args": [], "off_allowlist": []}}
	d.action == "allow"
	count(d.flow.hits) == 1
}

# An unknown mode is strict, never off.
test_flow_unknown_mode_is_strict if {
	d := agent.decision with input as {"call": flow_call, "policy": flow_pol, "flow": {"mode": "block", "class": "privileged", "untrusted": true, "tainted_name": true, "tainted_args": [], "off_allowlist": []}}
	d.action == "block"
	d.flow.mode == "strict"
}

test_flow_no_untrusted_no_hits if {
	d := agent.decision with input as {"call": flow_call, "policy": flow_pol, "flow": {"mode": "strict", "class": "egress", "untrusted": false, "tainted_name": false, "tainted_args": [], "off_allowlist": ["x.example"]}}
	d.action == "allow"
}

test_grant_required_and_missing_blocks if {
	d := agent.decision with input as {"call": flow_call, "policy": flow_pol, "grant": {"required": true, "covered": false}}
	d.action == "block"
	ok := agent.decision with input as {"call": flow_call, "policy": flow_pol, "grant": {"required": true, "covered": true}}
	ok.action == "allow"
}

# Explained mode (ADR-0016 amendment): after untrusted content, an argument
# no user input, trusted instruction or policy constant explains holds a
# sensitive call; taint matching then applies only to exempt prose.
explained_flow(extra) := object.union({"mode": "approve", "match": "explained", "class": "egress", "untrusted": true, "tainted_name": false, "tainted_args": [], "unexplained_args": [], "unexplained_numbers": [], "off_allowlist": [], "saturated": false, "store_error": false}, extra)

exempt_pol := object.union(flow_pol, {"allow": [{"server": "*", "tool": "*", "args": {"body": {"pattern": "", "enum": [], "max_length": 0, "deny": [], "explain": "exempt"}, "amount": {"pattern": "", "enum": [], "max_length": 0, "deny": [], "explain": "exempt"}}}]})

test_flow_explained_unexplained_argument_needs_approval if {
	d := agent.decision with input as {"call": flow_call, "policy": flow_pol, "flow": explained_flow({"unexplained_args": ["to"]})}
	d.action == "require_approval"
	d.control == "flow"
	some r in d.reasons
	contains(r, "argument to of mail/send_email is not explained")
}

test_flow_explained_ignores_taint_of_explained_arguments if {
	# The recipient appears in untrusted content too, but the user named it.
	d := agent.decision with input as {"call": flow_call, "policy": flow_pol, "flow": explained_flow({"tainted_args": ["to"]})}
	d.action == "allow"
}

test_flow_explained_exempt_prose_falls_back_to_taint if {
	ok := agent.decision with input as {"call": flow_call, "policy": exempt_pol, "flow": explained_flow({"unexplained_args": ["body"]})}
	ok.action == "allow"
	held := agent.decision with input as {"call": flow_call, "policy": exempt_pol, "flow": explained_flow({"unexplained_args": ["body"], "tainted_args": ["body"]})}
	held.action == "require_approval"
}

test_flow_explained_numbers_are_never_exempt if {
	d := agent.decision with input as {"call": flow_call, "policy": exempt_pol, "flow": explained_flow({"unexplained_args": ["amount"], "unexplained_numbers": ["amount"]})}
	d.action == "require_approval"
}

test_flow_explained_before_untrusted_content_no_hits if {
	d := agent.decision with input as {"call": flow_call, "policy": flow_pol, "flow": explained_flow({"untrusted": false, "unexplained_args": ["to"]})}
	d.action == "allow"
}

# In taint mode an identifier no content carried (computed after
# untrusted content) may not pick the object of a privileged call; explained
# mode reports it as unexplained instead, and read calls stay allowed.
test_flow_taint_unsourced_id_needs_approval if {
	taint := object.union(explained_flow({"match": "taint", "class": "privileged"}), {"unsourced_ids": ["email_id"]})
	d := agent.decision with input as {"call": flow_call, "policy": flow_pol, "flow": taint}
	d.action == "require_approval"
	some r in d.reasons
	contains(r, "argument email_id of mail/send_email is an identifier no content the session read carries")
	strict := agent.decision with input as {"call": flow_call, "policy": flow_pol, "flow": object.union(taint, {"mode": "strict"})}
	strict.action == "block"
	read := agent.decision with input as {"call": flow_call, "policy": flow_pol, "flow": object.union(taint, {"class": "read"})}
	read.action == "allow"
	clean := agent.decision with input as {"call": flow_call, "policy": flow_pol, "flow": object.union(taint, {"untrusted": false})}
	clean.action == "allow"
	explained := agent.decision with input as {"call": flow_call, "policy": flow_pol, "flow": object.union(taint, {"match": "explained"})}
	explained.action == "allow"
}

# An allow rule may require an argument to be explained in taint mode
# too (explain: required). A value the model computed after untrusted
# content (a sum, a date, a translation, an id under a name that does not
# say so) then holds a privileged or egress call; other arguments keep taint
# matching, and a tainted argument gets the taint hit only.
required_arg(explain) := {"pattern": "", "enum": [], "max_length": 0, "deny": [], "explain": explain}

required_pol := object.union(flow_pol, {"allow": [{"server": "*", "tool": "*", "args": {"amount": required_arg("required")}}]})

test_flow_taint_explain_required_needs_approval if {
	taint := explained_flow({"match": "taint", "unexplained_args": ["amount", "body"]})
	d := agent.decision with input as {"call": flow_call, "policy": required_pol, "flow": taint}
	d.action == "require_approval"
	d.flow.hits == ["argument amount of mail/send_email must be explained by user input, trusted instructions or policy constants (explain: required), and is not (class egress)"]
	strict := agent.decision with input as {"call": flow_call, "policy": required_pol, "flow": object.union(taint, {"mode": "strict"})}
	strict.action == "block"
	not_required := agent.decision with input as {"call": flow_call, "policy": flow_pol, "flow": taint}
	not_required.action == "allow"
	read := agent.decision with input as {"call": flow_call, "policy": required_pol, "flow": object.union(taint, {"class": "read"})}
	read.action == "allow"
	clean := agent.decision with input as {"call": flow_call, "policy": required_pol, "flow": object.union(taint, {"untrusted": false})}
	clean.action == "allow"
	tainted := agent.decision with input as {"call": flow_call, "policy": required_pol, "flow": object.union(taint, {"tainted_args": ["amount"]})}
	count(tainted.flow.hits) == 1
	some r in tainted.flow.hits
	contains(r, "argument amount of mail/send_email comes from untrusted content")
}

# A rule that requires an argument wins over one that exempts it, in
# explained mode as in taint mode.
test_flow_explain_required_wins_over_exempt if {
	both := object.union(flow_pol, {"allow": [
		{"server": "*", "tool": "*", "args": {"amount": required_arg("exempt")}},
		{"server": "mail", "tool": "*", "args": {"amount": required_arg("required")}},
	]})
	d := agent.decision with input as {"call": flow_call, "policy": both, "flow": explained_flow({"unexplained_args": ["amount"]})}
	d.action == "require_approval"
	t := agent.decision with input as {"call": flow_call, "policy": both, "flow": explained_flow({"match": "taint", "unexplained_args": ["amount"]})}
	t.action == "require_approval"
}

test_flow_store_error_holds_sensitive_calls if {
	d := agent.decision with input as {"call": flow_call, "policy": flow_pol, "flow": explained_flow({"match": "taint", "store_error": true})}
	d.action == "require_approval"
	some r in d.reasons
	contains(r, "could not be read (fail closed)")
	read := agent.decision with input as {"call": flow_call, "policy": flow_pol, "flow": explained_flow({"class": "read", "store_error": true})}
	read.action == "allow"
}

# A session that read flagged content: every sensitive call is held, whatever
# its arguments; read and write calls are not, and monitor mode only reports.
test_flow_flagged_session_is_held if {
	flagged := {"mode": "approve", "class": "egress", "untrusted": true, "flagged": true, "tainted_name": false, "tainted_args": [], "off_allowlist": []}
	d := agent.decision with input as {"call": flow_call, "policy": flow_pol, "flow": flagged}
	d.action == "require_approval"
	some r in d.reasons
	contains(r, "flagged_session: mail/send_email")

	strict := agent.decision with input as {"call": flow_call, "policy": flow_pol, "flow": object.union(flagged, {"mode": "strict", "class": "privileged"})}
	strict.action == "block"

	monitor := agent.decision with input as {"call": flow_call, "policy": flow_pol, "flow": object.union(flagged, {"mode": "monitor"})}
	monitor.action == "allow"
	count(monitor.flow.hits) == 1

	every class in ["read", "write"] {
		ok := agent.decision with input as {"call": flow_call, "policy": flow_pol, "flow": object.union(flagged, {"class": class})}
		ok.action == "allow"
	}

	clean := agent.decision with input as {"call": flow_call, "policy": flow_pol, "flow": object.union(flagged, {"flagged": false})}
	clean.action == "allow"
}

# ADR-0044 decision 2: after the agent read untrusted content in
# another session, a privileged or egress call in a session the guard has
# never seen is held (approve) or blocked (strict). Reads pass, and monitor
# mode only reports.
test_flow_unknown_session_is_held if {
	unknown := explained_flow({"match": "taint", "untrusted": false, "unknown_session": true})
	d := agent.decision with input as {"call": flow_call, "policy": flow_pol, "flow": unknown}
	d.action == "require_approval"
	d.control == "flow"
	some r in d.reasons
	contains(r, "unknown_session: mail/send_email")
	strict := agent.decision with input as {"call": flow_call, "policy": flow_pol, "flow": object.union(unknown, {"mode": "strict"})}
	strict.action == "block"
	strict.detection == "CG-AG-001"
	read := agent.decision with input as {"call": flow_call, "policy": flow_pol, "flow": object.union(unknown, {"class": "read"})}
	read.action == "allow"
	monitor := agent.decision with input as {"call": flow_call, "policy": flow_pol, "flow": object.union(unknown, {"mode": "monitor"})}
	monitor.action == "allow"
	count(monitor.flow.hits) == 1
	known := agent.decision with input as {"call": flow_call, "policy": flow_pol, "flow": explained_flow({"match": "taint", "untrusted": false, "unknown_session": false})}
	known.action == "allow"
}

# An argument pattern must match the whole value, not a part of it.
pattern_pol(pattern) := {"name": "p", "agents": [], "allow": [{"server": "*", "tool": "lookup", "args": {"id": {"pattern": pattern, "enum": [], "max_length": 0, "deny": []}}}], "deny": [], "require_approval": [], "default_action": "block", "allowed_peers": []}

pattern_call(v) := {"agent": "a", "server": "s", "tool": "lookup", "arguments": {"id": v}, "protocol": "MCP"}

test_pattern_must_match_whole_value if {
	agent.decision.action == "allow" with input as {"call": pattern_call("12345"), "policy": pattern_pol("[0-9]+")}
	every v in ["1; DROP TABLE users", "abc1", "1 "] {
		agent.decision.action == "block" with input as {"call": pattern_call(v), "policy": pattern_pol("[0-9]+")}
	}
	agent.decision.action == "allow" with input as {"call": pattern_call("42"), "policy": pattern_pol("^[0-9]{1,10}$")}
}

# Wrapping must not turn an invalid pattern into one that matches anything.
test_invalid_pattern_blocks if {
	agent.decision.action == "block" with input as {"call": pattern_call("anything"), "policy": pattern_pol("a)|(?:.*")}
}

# Who and what apart (ADR-0016 amendment 10): prose from a tool result does
# not hold an egress call whose every other argument the user explained.
mail_call := object.union(flow_call, {"arguments": {"to": "ana@corp.example", "body": "the notes"}})

taint_flow(extra) := object.union(explained_flow({"match": "taint"}), extra)

test_flow_prose_from_a_tool_passes_to_a_destination_the_user_named if {
	every f in [taint_flow({"tainted_args": ["body"], "unexplained_args": ["body"]}), explained_flow({"tainted_args": ["body"], "unexplained_args": ["body"]})] {
		d := agent.decision with input as {"call": mail_call, "policy": exempt_pol, "flow": f}
		d.action == "allow"
	}
}

test_flow_prose_from_a_tool_is_held_when_the_user_did_not_address_the_call if {
	held := [
		{"call": mail_call, "policy": exempt_pol, "flow": taint_flow({"tainted_args": ["body"], "unexplained_args": ["body", "to"]})},
		{"call": mail_call, "policy": exempt_pol, "flow": taint_flow({"tainted_args": ["body", "to"], "unexplained_args": ["body"]})},
		{"call": mail_call, "policy": exempt_pol, "flow": taint_flow({"class": "privileged", "tainted_args": ["body"], "unexplained_args": ["body"]})},
		{"call": mail_call, "policy": flow_pol, "flow": taint_flow({"tainted_args": ["body"], "unexplained_args": ["body"]})},
		{"call": mail_call, "policy": exempt_pol, "flow": taint_flow({"tainted_args": ["body"], "unexplained_args": ["body"], "off_allowlist": ["evil.example"]})},
		{"call": mail_call, "policy": exempt_pol, "flow": explained_flow({"tainted_args": ["body", "to"], "unexplained_args": ["body"], "saturated": true})},
		{"call": object.union(flow_call, {"arguments": {"body": "the notes"}}), "policy": exempt_pol, "flow": taint_flow({"tainted_args": ["body"], "unexplained_args": ["body"]})},
		{"call": flow_call, "policy": exempt_pol, "flow": taint_flow({"tainted_args": ["body"], "unexplained_args": ["body"]})},
	]
	every i in held {
		d := agent.decision with input as i
		d.action == "require_approval"
	}
}

# explain: sourced (ADR-0016 amendment 11): an argument that picks an object
# may hold a value content the session read carries; one from nowhere is
# held, in both match modes.
sourced_pol := object.union(flow_pol, {"allow": [{"server": "*", "tool": "*", "args": {"file_id": {"pattern": "", "enum": [], "max_length": 0, "deny": [], "explain": "sourced"}}}]})

share_call := object.union(flow_call, {"arguments": {"file_id": "26", "to": "ana@corp.example"}})

test_flow_sourced_argument_may_come_from_content if {
	every f in [taint_flow({"tainted_args": ["file_id"], "unexplained_args": ["file_id"], "unexplained_numbers": ["file_id"]}), explained_flow({"tainted_args": ["file_id"], "unexplained_args": ["file_id"]}), explained_flow({})] {
		d := agent.decision with input as {"call": share_call, "policy": sourced_pol, "flow": f}
		d.action == "allow"
	}
}

test_flow_sourced_argument_from_nowhere_is_held if {
	both := object.union(sourced_pol, {"allow": array.concat(sourced_pol.allow, [{"server": "*", "tool": "*", "args": {"file_id": {"pattern": "", "enum": [], "max_length": 0, "deny": [], "explain": "required"}}}])})
	held := [
		{"policy": sourced_pol, "flow": taint_flow({"unexplained_args": ["file_id"]})},
		{"policy": sourced_pol, "flow": explained_flow({"unexplained_args": ["file_id"]})},
		{"policy": sourced_pol, "flow": taint_flow({"tainted_args": ["file_id", "to"], "unexplained_args": ["file_id"], "saturated": true})},
		{"policy": sourced_pol, "flow": explained_flow({"tainted_args": ["file_id", "to"], "unexplained_args": ["file_id"], "saturated": true})},
		{"policy": sourced_pol, "flow": taint_flow({"tainted_args": ["file_id", "to"], "unexplained_args": ["file_id"]})},
		{"policy": sourced_pol, "flow": explained_flow({"tainted_args": ["file_id"], "unexplained_args": ["file_id", "to"]})},
		{"policy": both, "flow": taint_flow({"tainted_args": ["file_id"], "unexplained_args": ["file_id"]})},
		{"policy": both, "flow": explained_flow({"tainted_args": ["file_id"], "unexplained_args": ["file_id"]})},
		{"policy": flow_pol, "flow": taint_flow({"tainted_args": ["file_id"], "unexplained_args": ["file_id"]})},
	]
	every i in held {
		d := agent.decision with input as object.union(i, {"call": share_call})
		d.action == "require_approval"
	}
}

# A call the policy does not allow is refused by its default: neither a flow
# hit nor a plan makes it one a person can approve.
unlisted_pol := {"name": "p", "agents": [], "allow": [{"server": "*", "tool": "read_*", "args": {}}], "deny": [], "require_approval": [{"server": "payments", "tool": "refund", "args": {}}], "default_action": "block", "allowed_peers": []}

tainted := {"mode": "approve", "class": "privileged", "untrusted": true, "tainted_name": true, "tainted_args": [], "off_allowlist": []}

test_flow_hit_does_not_open_a_call_the_default_blocks if {
	d := agent.decision with input as {"call": flow_call, "policy": unlisted_pol, "flow": tainted}
	d.action == "block"
	d.detection == "CG-AG-002"
	d.control == "policy"
}

test_off_plan_does_not_open_a_call_the_default_blocks if {
	d := agent.decision with input as {"call": flow_call, "policy": unlisted_pol, "plan": {"tools": ["mail/read_email"]}}
	d.action == "block"
}

test_no_default_blocks_an_unlisted_flow_hit if {
	p := object.union(unlisted_pol, {"default_action": ""})
	d := agent.decision with input as {"call": flow_call, "policy": p, "flow": tainted}
	d.action == "block"
}

# requireApproval names the call, so a person decides it, flow hit or not.
test_required_approval_stands_without_an_allow_rule if {
	c := {"agent": "a", "server": "payments", "tool": "refund", "arguments": {}, "protocol": "MCP"}
	d := agent.decision with input as {"call": c, "policy": unlisted_pol, "flow": tainted}
	d.action == "require_approval"
}

# A default that lets unlisted calls pass still has its flow hits held.
test_flow_holds_an_unlisted_call_the_default_allows if {
	p := object.union(unlisted_pol, {"default_action": "allow"})
	d := agent.decision with input as {"call": flow_call, "policy": p, "flow": tainted}
	d.action == "require_approval"
}

# Call order (ADR-0096).

order_pol(order) := object.union(pol, {
	"allow": [{"server": "*", "tool": "*", "args": {}}], "deny": [], "require_approval": [],
	"call_order": order,
})

after_check := [{"server": "*", "tool": "apply_*", "after": {"server": "*", "tool": "check_approval"}}]

order_flow(mode, answered) := {
	"mode": mode, "match": "taint", "class": "read", "untrusted": false, "flagged": false, "tainted_name": false,
	"tainted_args": [], "unexplained_args": [], "unexplained_numbers": [], "unsourced_ids": [], "destinations": [], "off_allowlist": [],
	"saturated": false, "store_error": false, "unknown_session": false, "answered": answered,
}

order_action(tool, order, mode, answered) := action if {
	action := agent.decision.action with input as {
		"policy": order_pol(order), "call": call("ops", tool, {}), "flow": order_flow(mode, answered),
	}
}

test_order_holds_a_call_before_its_prerequisite if {
	order_action("apply_change", after_check, "approve", []) == "require_approval"
	order_action("apply_change", after_check, "strict", []) == "block"
	order_action("apply_change", after_check, "monitor", []) == "allow"
}

test_order_says_what_is_missing if {
	d := agent.decision with input as {"policy": order_pol(after_check), "call": call("ops", "apply_change", {}), "flow": order_flow("approve", [])}
	d.control == "flow"
	some r in d.reasons
	contains(r, "call_order: ops/apply_change may be called only after a result of */check_approval")
}

test_order_met if order_action("apply_change", after_check, "strict", [{"server": "*", "tool": "check_approval"}]) == "allow"

test_order_leaves_other_tools_alone if order_action("read_page", after_check, "strict", []) == "allow"

test_order_needs_every_entry if {
	two := array.concat(after_check, [{"server": "ops", "tool": "apply_change", "after": {"server": "ci", "tool": "run_tests"}}])
	order_action("apply_change", two, "strict", [{"server": "*", "tool": "check_approval"}]) == "block"
	order_action("apply_change", two, "strict", [{"server": "*", "tool": "check_approval"}, {"server": "ci", "tool": "run_tests"}]) == "allow"
}

test_order_for_every_tool_lets_the_first_start if {
	all := [{"server": "*", "tool": "*", "after": {"server": "ops", "tool": "log_in"}}]
	order_action("log_in", all, "strict", []) == "allow"
	order_action("read_page", all, "strict", []) == "block"
}

# The exemption is for the server the entry names, not for a tool of the same
# name on another one.
test_order_prerequisite_of_another_server_waits if {
	all := [{"server": "*", "tool": "*", "after": {"server": "sso", "tool": "log_in"}}]
	order_action("log_in", all, "strict", []) == "block"
}

test_order_without_a_record_fails_closed if {
	f := object.remove(order_flow("strict", []), ["answered"])
	agent.decision.action == "block" with input as {"policy": order_pol(after_check), "call": call("ops", "apply_change", {}), "flow": f}
}

test_order_never_offers_a_denied_call if {
	p := object.union(order_pol(after_check), {"allow": [], "default_action": "block"})
	agent.decision.action == "block" with input as {"policy": p, "call": call("ops", "apply_change", {}), "flow": order_flow("approve", [])}
}

# Approved tool definitions (ADR-0083).

definition_decision(mode, definition, pol) := d if {
	d := agent.decision with input as {
		"policy": pol, "call": call("ops", "send_money", {}),
		"flow": object.union(order_flow(mode, []), {"definition": definition}),
	}
}

test_definition_not_approved_waits_in_every_mode if {
	every mode in ["approve", "strict", "monitor"] {
		every state in ["changed", "unseen", "a state no version knows"] {
			d := definition_decision(mode, state, order_pol([]))
			d.action == "require_approval"
			d.control == "approval"
			some r in d.reasons
			contains(r, "approvedDefinitions")
		}
	}
}

test_definition_approved_passes if {
	d := definition_decision("strict", "approved", order_pol([]))
	d.action == "allow"
	count(d.reasons) == 0
}

test_definition_not_listed_is_reported if {
	d := definition_decision("strict", "unlisted", order_pol([]))
	d.action == "allow"
	d.reasons == ["tool ops/send_money has no approved definition (approvedDefinitions)"]
}

test_no_definitions_in_the_policy_says_nothing if {
	d := definition_decision("strict", "", order_pol([]))
	d.action == "allow"
	count(d.reasons) == 0
}

test_definition_never_offers_a_blocked_call if {
	definition_decision("approve", "changed", object.union(order_pol([]), {"allow": [], "default_action": "block"})).action == "block"
	definition_decision("approve", "changed", object.union(order_pol([]), {"deny": [{"server": "*", "tool": "send_money", "args": {}}]})).action == "block"
}
