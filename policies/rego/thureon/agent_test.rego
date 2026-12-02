package thureon.agent_test

import rego.v1

import data.thureon.agent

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
