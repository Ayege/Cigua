# CI / pre-commit gate over scan findings. Input contract:
# core/app.CIGateInput, type-checked against
# policies/schemas/ci_gate_input.json (B140).

# METADATA
# scope: package
# schemas:
#   - input: schema.ci_gate_input
package cigua.ci

import rego.v1

sev := {"unknown": 0, "info": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}

blocking contains f if {
	some f in input.findings
	sev[f.severity] >= sev[input.profile.fail_on]
}

reasons contains sprintf("%s %s at %s (%s)", [f.severity, f.detection_id, f.location, f.source]) if some f in blocking

# Scanners that crash fail the gate: an unscanned artifact is not a clean one.
reasons contains sprintf("scanner %s failed", [s]) if some s in input.failed_scanners

# User-defined custom rules (e.g. custom model rules) live in package
# cigua.custom and add entries to `violations` ({message}).
custom contains v.message if some v in data.cigua.custom.violations

reasons contains sprintf("custom rule: %s", [m]) if some m in custom

allowed if {
	count(custom) == 0
	count(blocking) == 0
	count(input.failed_scanners) == 0
}

default allowed := false

decision := {
	"allowed": allowed,
	"action": gate_action,
	"reasons": sort([r | some r in reasons]),
}

gate_action := "allow" if allowed

gate_action := "block" if not allowed
