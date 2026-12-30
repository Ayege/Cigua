# AI posture rules (M6). Input contract: core/app.PostureInput, type-checked
# against policies/schemas/posture_input.json; an asset's properties are open.
# Each violation: {asset_id, detection_id, message, remediation}.

# METADATA
# scope: package
# schemas:
#   - input: schema.posture_input
package cigua.posture

import rego.v1

prop(a, k) := object.get(a.properties, k, "")

violations contains v if {
	some a in input.assets
	a.kind == "endpoint"
	prop(a, "exposure") == "public"
	prop(a, "auth") in {"", "none"}
	v := {"asset_id": a.id, "detection_id": "CG-POS-001", "message": sprintf("model endpoint %s is publicly exposed without authentication", [a.name]), "remediation": "Put the endpoint behind the Cigua gateway or require authentication."}
}

violations contains v if {
	some a in input.assets
	a.kind == "mcp_server"
	prop(a, "transport") in {"http", "sse"}
	startswith(prop(a, "url"), "http://")
	v := {"asset_id": a.id, "detection_id": "CG-POS-002", "message": sprintf("MCP server %s uses plaintext HTTP", [a.name]), "remediation": "Use HTTPS (or stdio) for MCP servers."}
}

violations contains v if {
	some a in input.assets
	prop(a, "secrets_in_config") == "true"
	v := {"asset_id": a.id, "detection_id": "CG-POS-003", "message": sprintf("%s %s has plaintext secrets in its configuration", [a.kind, a.name]), "remediation": "Move secrets to a secret store and reference them."}
}

violations contains v if {
	some a in input.assets
	a.kind in {"endpoint", "agent", "mcp_server"}
	prop(a, "privileged") == "true"
	v := {"asset_id": a.id, "detection_id": "CG-POS-004", "message": sprintf("%s %s runs privileged", [a.kind, a.name]), "remediation": "Drop privileged mode and add a restrictive securityContext."}
}

# CG-POS-016 (Phase 17.8): an agent that executes code runs without a
# sandboxing RuntimeClass (gVisor or Kata), so generated code shares the
# node kernel.
sandbox_runtimes := {"gvisor", "runsc", "kata", "kata-qemu", "kata-clh", "kata-fc"}

violations contains v if {
	some a in input.assets
	a.kind == "agent"
	prop(a, "executes_code") == "true"
	not prop(a, "runtime_class") in sandbox_runtimes
	v := {"asset_id": a.id, "detection_id": "CG-POS-016", "message": sprintf("agent %s executes code without a sandbox runtime (runtimeClassName %q)", [a.name, prop(a, "runtime_class")]), "remediation": "Run it with runtimeClassName: gvisor or kata (deploy/sandbox), and add AgentPolicy containment."}
}

violations contains v if {
	some a in input.assets
	a.kind == "model"
	not prop(a, "signed") in {"true", "enforced"}
	v := {"asset_id": a.id, "detection_id": "CG-POS-005", "message": sprintf("model %s has no verified signature", [a.name]), "remediation": "Sign with OpenSSF model-signing (cigua sign) and enforce admission."}
}

# CG-POS-029: a model on the Hugging Face Hub that loads through
# pickle, that anyone can download (not gated; gating the Hub reply did not
# show counts as not gated) and whose author is not on the trusted list
# (`cigua inventory --hf-trusted-author`). Properties from
# registries.HFProvenance.
violations contains v if {
	some a in input.assets
	a.kind == "model"
	prop(a, "hub") == "huggingface"
	not prop(a, "pickle_files") in {"", "0"}
	not prop(a, "gated") in {"auto", "manual"}
	prop(a, "author_trusted") != "true"
	modified := object.get({"": "unknown"}, prop(a, "last_modified"), prop(a, "last_modified"))
	v := {"asset_id": a.id, "detection_id": "CG-POS-029", "message": sprintf("Hugging Face model %s has %s pickle file(s), is not gated and its author %q is not on the trusted list (last modified %s)", [a.name, prop(a, "pickle_files"), prop(a, "author"), modified]), "remediation": "Use a safetensors revision or a model from a trusted author; otherwise scan it (cigua scan hf://ORG/REPO@COMMIT) and load it by commit. Add the author with --hf-trusted-author only after review."}
}

violations contains v if {
	some a in input.assets
	a.kind in {"agent", "mcp_server", "endpoint"}
	prop(a, "cluster_admin") == "true"
	v := {"asset_id": a.id, "detection_id": "CG-POS-006", "message": sprintf("%s %s has cluster-admin-level permissions", [a.kind, a.name]), "remediation": "Bind a least-privilege Role instead."}
}

# Cloud identities (Cloud Custodian matches, ADR-0007): an identity an AI
# workload runs as holds a broad role (a Google Cloud service account, an AWS
# role SageMaker or Bedrock assumes, an Azure service principal or managed
# identity).
broad_identity_remediation := {
	"gcp": "Give AI workloads a dedicated service account with only the roles they use (for Vertex AI: roles/aiplatform.user and narrower), and remove owner, editor and admin bindings.",
	"aws": "Give each SageMaker, Bedrock or AgentCore role a policy for the resources it uses: detach AdministratorAccess, PowerUserAccess, IAMFullAccess and the SageMaker and Bedrock full-access policies, and remove IAM write actions from its policies.",
	"azure": "Assign managed identities and service principals a role on the resources they use (for Azure OpenAI: Cognitive Services OpenAI User), not Owner, Contributor, an access administrator or an AI administrator role on the subscription or management group.",
}

violations contains v if {
	some a in input.assets
	prop(a, "excessive_permissions") == "true"
	v := {"asset_id": a.id, "detection_id": "CG-POS-006", "message": sprintf("%s %s holds broad roles in %s %s: %s", [object.get({"": "identity"}, prop(a, "identity_type"), prop(a, "identity_type")), a.name, prop(a, "provider"), prop(a, "account"), prop(a, "roles")]), "remediation": object.get(broad_identity_remediation, prop(a, "provider"), "Give the identity only the permissions the AI workload uses, and remove owner and administrator roles.")}
}

violations contains v if {
	some a in input.assets
	a.kind == "skill"
	prop(a, "trust") != "trusted"
	v := {"asset_id": a.id, "detection_id": "CG-POS-007", "message": sprintf("agent skill %s is not trusted (state %q)", [a.name, prop(a, "trust")]), "remediation": "Run cigua skill trust after review."}
}

violations contains v if {
	some a in input.assets
	a.kind == "dataset"
	prop(a, "public") == "true"
	v := {"asset_id": a.id, "detection_id": "CG-POS-008", "message": sprintf("dataset %s is publicly readable", [a.name]), "remediation": "Restrict bucket/object access."}
}

violations contains v if {
	some a in input.assets
	a.kind in {"endpoint", "mcp_server", "agent"}
	img := prop(a, "image")
	img != ""
	not contains(img, "@sha256:")
	v := {"asset_id": a.id, "detection_id": "CG-POS-009", "message": sprintf("%s %s image %s is not pinned by digest", [a.kind, a.name, img]), "remediation": "Pin images by digest."}
}

violations contains v if {
	some a in input.assets
	a.kind == "agent"
	prop(a, "agent_policy") == "none"
	v := {"asset_id": a.id, "detection_id": "CG-POS-010", "message": sprintf("agent %s (%s) has no AgentPolicy: its tool calls are not authorized", [a.name, prop(a, "spiffe_id")]), "remediation": "Create an AgentPolicy for this identity (zero trust: default block)."}
}

violations contains v if {
	some a in input.assets
	a.kind == "endpoint"
	a.source == "traffic"
	prop(a, "via_gateway") != "true"
	v := {"asset_id": a.id, "detection_id": "CG-POS-011", "message": sprintf("service %s calls %s directly, bypassing the AI gateway", [prop(a, "service"), prop(a, "provider_host")]), "remediation": "Route LLM traffic through the Cigua gateway (Envoy Gateway + guard)."}
}

# Threat intel (core/app.MatchAdvisories annotates package-bearing assets
# from the local advisory cache, refreshed by `cigua intel sync`).
violations contains v if {
	some a in input.assets
	ids := prop(a, "advisories")
	ids != ""
	fix := object.get({true: sprintf("Upgrade %s to %s or later.", [prop(a, "package"), prop(a, "fixed_in")]), false: sprintf("No fixed version is published for %s: remove it or isolate it.", [prop(a, "package")])}, prop(a, "fixed_in") != "", "")
	v := {"asset_id": a.id, "detection_id": "CG-POS-012", "severity": prop(a, "advisory_severity"), "message": sprintf("%s %s %s has %s", [prop(a, "ecosystem"), prop(a, "package"), prop(a, "version"), advisory_list(ids)]), "remediation": fix}
}

# advisory_list renders "2 known vulnerabilities (GHSA-a, GHSA-b)", capped at 3 ids.
advisory_list(ids) := s if {
	all := split(ids, ",")
	n := count(all)
	shown := concat(", ", array.slice(all, 0, 3))
	more := object.get({true: sprintf(" and %d more", [n - 3]), false: ""}, n > 3, "")
	noun := object.get({true: "known vulnerability", false: "known vulnerabilities"}, n == 1, "")
	s := sprintf("%d %s (%s%s)", [n, noun, shown, more])
}

violations contains v if {
	some a in input.assets
	prop(a, "malicious") == "true"
	v := {"asset_id": a.id, "detection_id": "CG-POS-013", "message": sprintf("%s package %s is reported malicious (%s)", [prop(a, "ecosystem"), prop(a, "package"), prop(a, "malicious_advisories")]), "remediation": "Remove it now, rotate any credentials it could read, and review what it ran."}
}

# Cloud AI-SPM (maturity plan 11.4). Facts come from Cloud Custodian output
# (adapters/outbound/inventory/custodian.go) and are the same for AWS, Azure
# and Google Cloud: network_access, local_auth, cmk, logging, guardrails.
cloud_name(a) := sprintf("%s %s (%s %s)", [object.get({"": a.kind}, prop(a, "ai_kind"), prop(a, "ai_kind")), a.name, prop(a, "provider"), prop(a, "account")])

violations contains v if {
	some a in input.assets
	prop(a, "network_access") == "public"
	pe := object.get({"false": " and has no private endpoint"}, prop(a, "private_endpoint"), "")
	v := {"asset_id": a.id, "detection_id": "CG-POS-022", "message": sprintf("%s accepts connections from public networks%s", [cloud_name(a), pe]), "remediation": "Disable public network access and reach the service through a private endpoint (Azure Private Link, Private Service Connect) or restrict it to known networks."}
}

violations contains v if {
	some a in input.assets
	prop(a, "local_auth") == "enabled"
	v := {"asset_id": a.id, "detection_id": "CG-POS-023", "message": sprintf("%s accepts API keys (local authentication)", [cloud_name(a)]), "remediation": "Disable local authentication (disableLocalAuth, or authMode AADToken) and use workload identities with role assignments."}
}

violations contains v if {
	some a in input.assets
	prop(a, "cmk") == "false"
	v := {"asset_id": a.id, "detection_id": "CG-POS-024", "message": sprintf("%s is not encrypted with a customer-managed key", [cloud_name(a)]), "remediation": "Configure a customer-managed key (Key Vault key, Cloud KMS encryptionSpec) where your data classification requires one; for Vertex AI this is set at creation."}
}

violations contains v if {
	some a in input.assets
	prop(a, "logging") == "off"
	v := {"asset_id": a.id, "detection_id": "CG-POS-025", "message": sprintf("%s has no audit or invocation logging", [cloud_name(a)]), "remediation": "Turn on diagnostic settings (Azure), model invocation logging (Bedrock) or request-response logging (Vertex AI) to a destination your SIEM reads."}
}

violations contains v if {
	some a in input.assets
	prop(a, "guardrails") == "none"
	v := {"asset_id": a.id, "detection_id": "CG-POS-026", "message": sprintf("%s has no guardrail configured", [cloud_name(a)]), "remediation": "Attach a guardrail (Bedrock Guardrails) to the agent or account, or route the traffic through the Cigua guard."}
}

# AI system register (Phase 20.4). An AIAsset with spec.register is an AI
# system; its register is flattened into properties (api/v1alpha1/register.go).
# CG-POS-017 reports an incomplete entry, an expired approval, a prohibited
# system, or a control measure its EU AI Act risk tier requires.
tier_controls := {
	"prohibited": [],
	"high": ["risk_management", "data_governance", "logging", "transparency", "human_oversight", "accuracy_robustness"],
	"limited": ["transparency"],
	"minimal": [],
	"gpai": ["technical_documentation"],
	"gpai-systemic": ["technical_documentation", "adversarial_testing", "incident_reporting", "cybersecurity"],
}

registered(a) if prop(a, "registered") == "true"

register_fields := {"owner": "owner", "purpose": "purpose", "risk_tier": "riskTier", "approved_by": "approval.approvedBy", "data_categories": "dataCategories"}

violations contains v if {
	some a in input.assets
	registered(a)
	missing := sort([f | some k, f in register_fields; prop(a, k) == ""])
	count(missing) > 0
	v := {"asset_id": a.id, "detection_id": "CG-POS-017", "message": sprintf("AI system %s has an incomplete register entry (missing %s)", [a.name, concat(", ", missing)]), "remediation": "Fill in spec.register on the AIAsset: owner, purpose, riskTier, dataCategories and approval."}
}

violations contains v if {
	some a in input.assets
	registered(a)
	prop(a, "risk_tier") == "prohibited"
	v := {"asset_id": a.id, "detection_id": "CG-POS-017", "severity": "critical", "message": sprintf("AI system %s is registered in the prohibited risk tier", [a.name]), "remediation": "Take the system out of service; prohibited practices (EU AI Act Art. 5) cannot be mitigated by controls."}
}

violations contains v if {
	some a in input.assets
	registered(a)
	have := {c | some c in split(prop(a, "controls"), ","); c != ""}
	missing := sort([c | some c in object.get(tier_controls, prop(a, "risk_tier"), []); not c in have])
	count(missing) > 0
	v := {"asset_id": a.id, "detection_id": "CG-POS-017", "message": sprintf("AI system %s (risk tier %s) lacks required controls: %s", [a.name, prop(a, "risk_tier"), concat(", ", missing)]), "remediation": "Put the controls in place and list them in spec.register.controls, or correct the risk tier."}
}

violations contains v if {
	some a in input.assets
	registered(a)
	exp := prop(a, "approval_expires")
	exp != ""
	time.now_ns() > expiry_ns(exp)
	v := {"asset_id": a.id, "detection_id": "CG-POS-017", "message": sprintf("approval of AI system %s expired on %s", [a.name, exp]), "remediation": "Review the system and renew spec.register.approval."}
}

expiry_ns(s) := time.parse_rfc3339_ns(concat("", [s, "T00:00:00Z"])) if count(s) == 10

expiry_ns(s) := time.parse_rfc3339_ns(s) if count(s) != 10

decision := {"allowed": count(violations) == 0, "action": "flag", "reasons": [], "violations": [v | some v in violations]}
