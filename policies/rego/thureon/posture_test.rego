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
