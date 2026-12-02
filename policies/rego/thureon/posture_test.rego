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
