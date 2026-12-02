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
