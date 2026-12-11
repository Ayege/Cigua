package cigua.posture_test

import rego.v1

import data.cigua.posture

test_public_endpoint if {
	vs := posture.decision.violations with input as {"assets": [{"id": "e1", "kind": "endpoint", "name": "vllm", "properties": {"exposure": "public"}}]}
	some v in vs
	v.detection_id == "CG-POS-001"
}

test_clean_endpoint if {
	vs := posture.decision.violations with input as {"assets": [{"id": "e1", "kind": "endpoint", "name": "vllm", "properties": {"exposure": "cluster", "image": "vllm@sha256:ab"}}]}
	count(vs) == 0
}

test_unsigned_model if {
	vs := posture.decision.violations with input as {"assets": [{"id": "m", "kind": "model", "name": "m", "properties": {}}]}
	some v in vs
	v.detection_id == "CG-POS-005"
}

test_agent_without_policy if {
	vs := posture.decision.violations with input as {"assets": [{"id": "a", "kind": "agent", "name": "bot", "properties": {"agent_policy": "none", "spiffe_id": "spiffe://x"}}]}
	some v in vs
	v.detection_id == "CG-POS-010"
}

test_enforced_signature_is_signed if {
	vs := posture.decision.violations with input as {"assets": [{"id": "m", "kind": "model", "name": "m", "properties": {"signed": "enforced"}}]}
	count(vs) == 0
}

test_direct_provider_traffic if {
	vs := posture.decision.violations with input as {"assets": [{"id": "e", "kind": "endpoint", "name": "x", "source": "traffic", "properties": {"service": "billing", "provider_host": "api.openai.com"}}]}
	some v in vs
	v.detection_id == "CG-POS-011"
}

test_known_vulnerable_package if {
	vs := posture.decision.violations with input as {"assets": [{"id": "p", "kind": "package", "name": "langchain-community", "properties": {"ecosystem": "PyPI", "package": "langchain-community", "version": "0.2.5", "advisories": "GHSA-1,GHSA-2", "advisory_severity": "critical", "fixed_in": "0.3.1"}}]}
	some v in vs
	v.detection_id == "CG-POS-012"
	v.severity == "critical"
	contains(v.remediation, "0.3.1")
	v.message == "PyPI langchain-community 0.2.5 has 2 known vulnerabilities (GHSA-1, GHSA-2)"
}

test_vulnerable_without_fix if {
	vs := posture.decision.violations with input as {"assets": [{"id": "p", "kind": "package", "name": "x", "properties": {"package": "x", "advisories": "GHSA-1", "advisory_severity": "high"}}]}
	some v in vs
	v.detection_id == "CG-POS-012"
	contains(v.remediation, "No fixed version")
}

test_malicious_mcp_server if {
	vs := posture.decision.violations with input as {"assets": [{"id": "m", "kind": "mcp_server", "name": "evil", "properties": {"ecosystem": "npm", "package": "mcp-server-evil", "malicious": "true", "malicious_advisories": "MAL-2026-1"}}]}
	some v in vs
	v.detection_id == "CG-POS-013"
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

pos017(props) := [v | some v in posture.decision.violations with input as {"assets": [{"id": "a", "kind": "endpoint", "name": "bot", "properties": props}]}; v.detection_id == "CG-POS-017"]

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
	v.detection_id == "CG-POS-016"
	s := object.union(a, {"properties": {"executes_code": "true", "runtime_class": "gvisor"}})
	count([x | some x in posture.violations with input as {"assets": [s]}; x.detection_id == "CG-POS-016"]) == 0
	n := object.union(a, {"properties": {"executes_code": "false", "runtime_class": ""}})
	count([x | some x in posture.violations with input as {"assets": [n]}; x.detection_id == "CG-POS-016"]) == 0
}

# Cloud AI-SPM facts from Cloud Custodian (CG-POS-022..026, and 006 for IAM).
cloud_ids(props) := {v.detection_id | some v in posture.violations with input as {"assets": [{"id": "c", "kind": "endpoint", "name": "acme-openai", "source": "cloud-custodian", "properties": props}]}}

test_cloud_public_network if {
	vs := posture.violations with input as {"assets": [{"id": "c", "kind": "endpoint", "name": "acme-openai", "properties": {"provider": "azure", "account": "sub-1", "ai_kind": "openai", "network_access": "public", "exposure": "public", "auth": "key", "private_endpoint": "false"}}]}
	some v in vs
	v.detection_id == "CG-POS-022"
	v.message == "openai acme-openai (azure sub-1) accepts connections from public networks and has no private endpoint"

	# Authenticated, so it is not an unauthenticated endpoint (CG-POS-001).
	count([x | some x in vs; x.detection_id == "CG-POS-001"]) == 0
}

test_cloud_facts_map_to_rules if {
	cloud_ids({"local_auth": "enabled"}) == {"CG-POS-023"}
	cloud_ids({"cmk": "false"}) == {"CG-POS-024"}
	cloud_ids({"logging": "off"}) == {"CG-POS-025"}
	cloud_ids({"guardrails": "none"}) == {"CG-POS-026"}
	cloud_ids({"network_access": "public", "auth": "iam", "exposure": "public", "local_auth": "enabled", "cmk": "false", "logging": "off", "guardrails": "none"}) == {"CG-POS-022", "CG-POS-023", "CG-POS-024", "CG-POS-025", "CG-POS-026"}
}

test_cloud_hardened_resource_is_clean if {
	cloud_ids({"provider": "azure", "account": "s", "region": "eastus", "cmk": "true", "private_endpoint": "true", "ai_kind": "aiservices", "rai_policy": "default"}) == set()
}

test_cloud_identity_with_broad_roles if {
	vs := posture.violations with input as {"assets": [{"id": "i", "kind": "agent", "name": "1-compute@developer.gserviceaccount.com", "properties": {"provider": "gcp", "account": "acme-ml", "identity_type": "serviceAccount", "roles": "roles/aiplatform.admin,roles/editor", "excessive_permissions": "true"}}]}
	some v in vs
	v.detection_id == "CG-POS-006"
	v.message == "serviceAccount 1-compute@developer.gserviceaccount.com holds broad roles in gcp acme-ml: roles/aiplatform.admin,roles/editor"
	contains(v.remediation, "roles/aiplatform.user")
	count(vs) == 1
}

# AWS roles and Azure role assignments (B33) are the same rule, with the
# provider's own remediation.
broad_identity(provider, identity_type, roles) := v if {
	vs := posture.violations with input as {"assets": [{"id": "i", "kind": "agent", "name": "ml-exec", "properties": {"provider": provider, "account": "acct", "identity_type": identity_type, "roles": roles, "excessive_permissions": "true"}}]}
	count(vs) == 1
	some v in vs
	v.detection_id == "CG-POS-006"
}

test_cloud_identity_with_broad_roles_aws if {
	v := broad_identity("aws", "role", "AmazonSageMakerFullAccess,iam:PutRolePolicy")
	v.message == "role ml-exec holds broad roles in aws acct: AmazonSageMakerFullAccess,iam:PutRolePolicy"
	contains(v.remediation, "AdministratorAccess")
	not contains(v.remediation, "Vertex")
}

test_cloud_identity_with_broad_roles_azure if {
	v := broad_identity("azure", "ServicePrincipal", "Contributor")
	v.message == "ServicePrincipal ml-exec holds broad roles in azure acct: Contributor"
	contains(v.remediation, "managed identit")
	not contains(v.remediation, "Vertex")
}

test_cloud_identity_unknown_provider_has_generic_remediation if {
	v := broad_identity("other", "", "admin")
	v.message == "identity ml-exec holds broad roles in other acct: admin"
	v.remediation != ""
}

# CG-POS-029 (B268): a Hugging Face model that loads through pickle, is not
# gated and comes from an author not on the trusted list.
hub_ids(props) := {v.detection_id |
	some v in posture.violations with input as {"assets": [{"id": "h", "kind": "model", "name": "someone/model", "source": "huggingface", "properties": object.union({"hub": "huggingface", "signed": "true"}, props)}]}
}

test_pos029_risky_hub_model if {
	vs := posture.violations with input as {"assets": [{"id": "h", "kind": "model", "name": "someone/model", "properties": {"hub": "huggingface", "signed": "true", "author": "someone", "author_trusted": "false", "gated": "false", "pickle_files": "2", "last_modified": "2026-11-02T10:00:00Z"}}]}
	some v in vs
	v.detection_id == "CG-POS-029"
	v.message == "Hugging Face model someone/model has 2 pickle file(s), is not gated and its author \"someone\" is not on the trusted list (last modified 2026-11-02T10:00:00Z)"
	count(vs) == 1
}

test_pos029_unknown_gating_and_missing_author_count_as_risky if {
	hub_ids({"gated": "unknown", "pickle_files": "1"}) == {"CG-POS-029"}
}

test_pos029_each_condition_clears_it if {
	risky := {"author": "someone", "author_trusted": "false", "gated": "false", "pickle_files": "1"}
	hub_ids(object.union(risky, {"pickle_files": "0"})) == set()
	hub_ids(object.union(risky, {"gated": "manual"})) == set()
	hub_ids(object.union(risky, {"gated": "auto"})) == set()
	hub_ids(object.union(risky, {"author_trusted": "true"})) == set()
}

test_pos029_only_hub_models if {
	vs := posture.violations with input as {"assets": [{"id": "m", "kind": "model", "name": "m.pkl", "properties": {"signed": "true", "gated": "false", "pickle_files": "1"}}]}
	count(vs) == 0
}
