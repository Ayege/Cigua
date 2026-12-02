# AI posture rules (M6). Input contract: core/app/inventory.go (RulePosture).
# Each violation: {asset_id, detection_id, message, remediation}.
package thureon.posture

import rego.v1

prop(a, k) := object.get(a.properties, k, "")

violations contains v if {
	some a in input.assets
	a.kind == "endpoint"
	prop(a, "exposure") == "public"
	prop(a, "auth") in {"", "none"}
	v := {"asset_id": a.id, "detection_id": "TH-POS-001", "message": sprintf("model endpoint %s is publicly exposed without authentication", [a.name]), "remediation": "Put the endpoint behind the Thureon gateway or require authentication."}
}

violations contains v if {
	some a in input.assets
	a.kind == "mcp_server"
	prop(a, "transport") in {"http", "sse"}
	startswith(prop(a, "url"), "http://")
	v := {"asset_id": a.id, "detection_id": "TH-POS-002", "message": sprintf("MCP server %s uses plaintext HTTP", [a.name]), "remediation": "Use HTTPS (or stdio) for MCP servers."}
}

violations contains v if {
	some a in input.assets
	prop(a, "secrets_in_config") == "true"
	v := {"asset_id": a.id, "detection_id": "TH-POS-003", "message": sprintf("%s %s has plaintext secrets in its configuration", [a.kind, a.name]), "remediation": "Move secrets to a secret store and reference them."}
}

violations contains v if {
	some a in input.assets
	a.kind in {"endpoint", "agent", "mcp_server"}
	prop(a, "privileged") == "true"
	v := {"asset_id": a.id, "detection_id": "TH-POS-004", "message": sprintf("%s %s runs privileged", [a.kind, a.name]), "remediation": "Drop privileged mode and add a restrictive securityContext."}
}

# TH-POS-016 (Phase 17.8): an agent that executes code runs without a
# sandboxing RuntimeClass (gVisor or Kata), so generated code shares the
# node kernel.
sandbox_runtimes := {"gvisor", "runsc", "kata", "kata-qemu", "kata-clh", "kata-fc"}

violations contains v if {
	some a in input.assets
	a.kind == "agent"
	prop(a, "executes_code") == "true"
	not prop(a, "runtime_class") in sandbox_runtimes
	v := {"asset_id": a.id, "detection_id": "TH-POS-016", "message": sprintf("agent %s executes code without a sandbox runtime (runtimeClassName %q)", [a.name, prop(a, "runtime_class")]), "remediation": "Run it with runtimeClassName: gvisor or kata (deploy/sandbox), and add AgentPolicy containment."}
}

violations contains v if {
	some a in input.assets
	a.kind == "model"
	not prop(a, "signed") in {"true", "enforced"}
	v := {"asset_id": a.id, "detection_id": "TH-POS-005", "message": sprintf("model %s has no verified signature", [a.name]), "remediation": "Sign with OpenSSF model-signing (thureon sign) and enforce admission."}
}

violations contains v if {
	some a in input.assets
	a.kind in {"agent", "mcp_server", "endpoint"}
	prop(a, "cluster_admin") == "true"
	v := {"asset_id": a.id, "detection_id": "TH-POS-006", "message": sprintf("%s %s has cluster-admin-level permissions", [a.kind, a.name]), "remediation": "Bind a least-privilege Role instead."}
}

violations contains v if {
	some a in input.assets
	a.kind == "skill"
	prop(a, "trust") != "trusted"
	v := {"asset_id": a.id, "detection_id": "TH-POS-007", "message": sprintf("agent skill %s is not trusted (state %q)", [a.name, prop(a, "trust")]), "remediation": "Run thureon skill trust after review."}
}

violations contains v if {
	some a in input.assets
	a.kind == "dataset"
	prop(a, "public") == "true"
	v := {"asset_id": a.id, "detection_id": "TH-POS-008", "message": sprintf("dataset %s is publicly readable", [a.name]), "remediation": "Restrict bucket/object access."}
}

violations contains v if {
	some a in input.assets
	a.kind in {"endpoint", "mcp_server", "agent"}
	img := prop(a, "image")
	img != ""
	not contains(img, "@sha256:")
	v := {"asset_id": a.id, "detection_id": "TH-POS-009", "message": sprintf("%s %s image %s is not pinned by digest", [a.kind, a.name, img]), "remediation": "Pin images by digest."}
}

violations contains v if {
	some a in input.assets
	a.kind == "agent"
	prop(a, "agent_policy") == "none"
	v := {"asset_id": a.id, "detection_id": "TH-POS-010", "message": sprintf("agent %s (%s) has no AgentPolicy: its tool calls are not authorized", [a.name, prop(a, "spiffe_id")]), "remediation": "Create an AgentPolicy for this identity (zero trust: default block)."}
}

violations contains v if {
	some a in input.assets
	a.kind == "endpoint"
	a.source == "traffic"
	prop(a, "via_gateway") != "true"
	v := {"asset_id": a.id, "detection_id": "TH-POS-011", "message": sprintf("service %s calls %s directly, bypassing the AI gateway", [prop(a, "service"), prop(a, "provider_host")]), "remediation": "Route LLM traffic through the Thureon gateway (Envoy Gateway + guard)."}
}

# Threat intel (core/app.MatchAdvisories annotates package-bearing assets
# from the local advisory cache, refreshed by `thureon intel sync`).
violations contains v if {
	some a in input.assets
	ids := prop(a, "advisories")
	ids != ""
	fix := object.get({true: sprintf("Upgrade %s to %s or later.", [prop(a, "package"), prop(a, "fixed_in")]), false: sprintf("No fixed version is published for %s: remove it or isolate it.", [prop(a, "package")])}, prop(a, "fixed_in") != "", "")
	v := {"asset_id": a.id, "detection_id": "TH-POS-012", "severity": prop(a, "advisory_severity"), "message": sprintf("%s %s %s has %s", [prop(a, "ecosystem"), prop(a, "package"), prop(a, "version"), advisory_list(ids)]), "remediation": fix}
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
	v := {"asset_id": a.id, "detection_id": "TH-POS-013", "message": sprintf("%s package %s is reported malicious (%s)", [prop(a, "ecosystem"), prop(a, "package"), prop(a, "malicious_advisories")]), "remediation": "Remove it now, rotate any credentials it could read, and review what it ran."}
}

# AI system register (Phase 20.4). An AIAsset with spec.register is an AI
# system; its register is flattened into properties (api/v1alpha1/register.go).
# TH-POS-017 reports an incomplete entry, an expired approval, a prohibited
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
	v := {"asset_id": a.id, "detection_id": "TH-POS-017", "message": sprintf("AI system %s has an incomplete register entry (missing %s)", [a.name, concat(", ", missing)]), "remediation": "Fill in spec.register on the AIAsset: owner, purpose, riskTier, dataCategories and approval."}
}

violations contains v if {
	some a in input.assets
	registered(a)
	prop(a, "risk_tier") == "prohibited"
	v := {"asset_id": a.id, "detection_id": "TH-POS-017", "severity": "critical", "message": sprintf("AI system %s is registered in the prohibited risk tier", [a.name]), "remediation": "Take the system out of service; prohibited practices (EU AI Act Art. 5) cannot be mitigated by controls."}
}

violations contains v if {
	some a in input.assets
	registered(a)
	have := {c | some c in split(prop(a, "controls"), ","); c != ""}
	missing := sort([c | some c in object.get(tier_controls, prop(a, "risk_tier"), []); not c in have])
	count(missing) > 0
	v := {"asset_id": a.id, "detection_id": "TH-POS-017", "message": sprintf("AI system %s (risk tier %s) lacks required controls: %s", [a.name, prop(a, "risk_tier"), concat(", ", missing)]), "remediation": "Put the controls in place and list them in spec.register.controls, or correct the risk tier."}
}

violations contains v if {
	some a in input.assets
	registered(a)
	exp := prop(a, "approval_expires")
	exp != ""
	time.now_ns() > expiry_ns(exp)
	v := {"asset_id": a.id, "detection_id": "TH-POS-017", "message": sprintf("approval of AI system %s expired on %s", [a.name, exp]), "remediation": "Review the system and renew spec.register.approval."}
}

expiry_ns(s) := time.parse_rfc3339_ns(concat("", [s, "T00:00:00Z"])) if count(s) == 10

expiry_ns(s) := time.parse_rfc3339_ns(s) if count(s) != 10

decision := {"allowed": count(violations) == 0, "action": "flag", "reasons": [], "violations": [v | some v in violations]}
