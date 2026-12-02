package thureon.posture_test

import rego.v1

import data.thureon.posture

test_public_endpoint if {
	vs := posture.decision.violations with input as {"assets": [{"id": "e1", "kind": "endpoint", "name": "vllm", "properties": {"exposure": "public"}}]}
	some v in vs
	v.detection_id == "TH-POS-001"
}

test_clean_endpoint if {
	vs := posture.decision.violations with input as {"assets": [{"id": "e1", "kind": "endpoint", "name": "vllm", "properties": {"exposure": "cluster", "image": "vllm@sha256:ab"}}]}
	count(vs) == 0
}

test_unsigned_model if {
	vs := posture.decision.violations with input as {"assets": [{"id": "m", "kind": "model", "name": "m", "properties": {}}]}
	some v in vs
	v.detection_id == "TH-POS-005"
}

test_agent_without_policy if {
	vs := posture.decision.violations with input as {"assets": [{"id": "a", "kind": "agent", "name": "bot", "properties": {"agent_policy": "none", "spiffe_id": "spiffe://x"}}]}
	some v in vs
	v.detection_id == "TH-POS-010"
}

test_enforced_signature_is_signed if {
	vs := posture.decision.violations with input as {"assets": [{"id": "m", "kind": "model", "name": "m", "properties": {"signed": "enforced"}}]}
	count(vs) == 0
}

test_direct_provider_traffic if {
	vs := posture.decision.violations with input as {"assets": [{"id": "e", "kind": "endpoint", "name": "x", "source": "traffic", "properties": {"service": "billing", "provider_host": "api.openai.com"}}]}
	some v in vs
	v.detection_id == "TH-POS-011"
}

test_known_vulnerable_package if {
	vs := posture.decision.violations with input as {"assets": [{"id": "p", "kind": "package", "name": "langchain-community", "properties": {"ecosystem": "PyPI", "package": "langchain-community", "version": "0.2.5", "advisories": "GHSA-1,GHSA-2", "advisory_severity": "critical", "fixed_in": "0.3.1"}}]}
	some v in vs
	v.detection_id == "TH-POS-012"
	v.severity == "critical"
	contains(v.remediation, "0.3.1")
	v.message == "PyPI langchain-community 0.2.5 has 2 known vulnerabilities (GHSA-1, GHSA-2)"
}

test_vulnerable_without_fix if {
	vs := posture.decision.violations with input as {"assets": [{"id": "p", "kind": "package", "name": "x", "properties": {"package": "x", "advisories": "GHSA-1", "advisory_severity": "high"}}]}
	some v in vs
	v.detection_id == "TH-POS-012"
	contains(v.remediation, "No fixed version")
}

test_malicious_mcp_server if {
	vs := posture.decision.violations with input as {"assets": [{"id": "m", "kind": "mcp_server", "name": "evil", "properties": {"ecosystem": "npm", "package": "mcp-server-evil", "malicious": "true", "malicious_advisories": "MAL-2026-1"}}]}
	some v in vs
	v.detection_id == "TH-POS-013"
}

test_package_without_advisories if {
	vs := posture.decision.violations with input as {"assets": [{"id": "p", "kind": "package", "name": "x", "properties": {"package": "x", "version": "1.0"}}]}
	count(vs) == 0
}

test_advisory_list_caps_ids if {
	posture.advisory_list("A,B,C,D,E") == "5 known vulnerabilities (A, B, C and 2 more)"
	posture.advisory_list("A") == "1 known vulnerability (A)"
}

register_props := {"registered": "true", "owner": "ml-team", "purpose": "support chat", "risk_tier": "high", "approved_by": "ciso", "data_categories": "personal", "controls": "accuracy_robustness,data_governance,human_oversight,logging,risk_management,transparency"}

pos017(props) := [v | some v in posture.decision.violations with input as {"assets": [{"id": "a", "kind": "endpoint", "name": "bot", "properties": props}]}; v.detection_id == "TH-POS-017"]

test_complete_high_risk_entry_is_clean if {
	count(pos017(register_props)) == 0
}

test_unregistered_asset_is_not_checked if {
	count(pos017({"exposure": "cluster"})) == 0
}

test_incomplete_entry if {
	vs := pos017(object.union(register_props, {"owner": "", "approved_by": ""}))
	count(vs) == 1
	contains(vs[0].message, "approval.approvedBy, owner")
}

test_missing_tier_control if {
	vs := pos017(object.union(register_props, {"controls": "logging"}))
	count(vs) == 1
	contains(vs[0].message, "human_oversight")
}

test_prohibited_tier_is_critical if {
	vs := pos017(object.union(register_props, {"risk_tier": "prohibited"}))
	some v in vs
	v.severity == "critical"
}

test_expired_approval if {
	count(pos017(object.union(register_props, {"approval_expires": "2020-01-01"}))) == 1
	count(pos017(object.union(register_props, {"approval_expires": "2999-01-01T00:00:00Z"}))) == 0
}

test_minimal_tier_needs_no_controls if {
	count(pos017(object.union(register_props, {"risk_tier": "minimal", "controls": ""}))) == 0
}

test_pos016_code_agent_without_sandbox if {
	a := {"id": "a1", "kind": "agent", "name": "coder", "properties": {"executes_code": "true", "runtime_class": ""}}
	some v in posture.violations with input as {"assets": [a]}
	v.detection_id == "TH-POS-016"
	s := object.union(a, {"properties": {"executes_code": "true", "runtime_class": "gvisor"}})
	count([x | some x in posture.violations with input as {"assets": [s]}; x.detection_id == "TH-POS-016"]) == 0
	n := object.union(a, {"properties": {"executes_code": "false", "runtime_class": ""}})
	count([x | some x in posture.violations with input as {"assets": [n]}; x.detection_id == "TH-POS-016"]) == 0
}
