# Cigua Bench gate (Phase 9). Input contract: core/app.BenchGateInput,
# type-checked against policies/schemas/bench_gate_input.json.
# Blocks a detector (or a plugin upgrade) whose scorecard misses an absolute
# target, regresses against the baseline, exceeds the latency budget, or errors.

# METADATA
# scope: package
# schemas:
#   - input: schema.bench_gate_input
package cigua.bench

import rego.v1

default_max_f1_drop := 0.02

default_max_fpr_rise := 0.005

default_p95_budget_ms := 50

default_max_error_rate := 0.01

limit(name, def) := v if {
	v := input.limits[name]
	v > 0
} else := def

# --- regression vs. baseline ----------------------------------------------------
reasons contains sprintf("%s: F1 dropped from %v to %v (allowed -%v)", [id, b.f1, c.f1, limit("max_f1_drop", default_max_f1_drop)]) if {
	some id, b in input.baseline.detections
	c := input.candidate.detections[id]
	b.f1 - c.f1 > limit("max_f1_drop", default_max_f1_drop)
}

reasons contains sprintf("%s: FPR rose from %v to %v (allowed +%v)", [id, b.fpr, c.fpr, limit("max_fpr_rise", default_max_fpr_rise)]) if {
	some id, b in input.baseline.detections
	c := input.candidate.detections[id]
	c.fpr - b.fpr > limit("max_fpr_rise", default_max_fpr_rise)
}

reasons contains sprintf("%s: covered by the baseline but missing from the candidate", [id]) if {
	some id, _ in input.baseline.detections
	not input.candidate.detections[id]
}

# --- absolute targets per id ------------------------------------------------------
reasons contains sprintf("%s: F1 %v below target %v", [id, c.f1, t.min_f1]) if {
	some id, t in input.limits.targets
	c := input.candidate.detections[id]
	t.min_f1 > 0
	c.f1 < t.min_f1
}

reasons contains sprintf("%s: recall %v below target %v", [id, c.recall, t.min_recall]) if {
	some id, t in input.limits.targets
	c := input.candidate.detections[id]
	t.min_recall > 0
	c.recall < t.min_recall
}

reasons contains sprintf("%s: FPR %v above target %v", [id, c.fpr, t.max_fpr]) if {
	some id, t in input.limits.targets
	c := input.candidate.detections[id]
	t.max_fpr > 0
	c.fpr > t.max_fpr
}

# --- false alarms that were not measured -----------------------------------------
# A score with attacks and no benign sample has an FPR of zero by arithmetic,
# so it meets no false-positive target and cannot replace one that was measured.
attack_only(c) if {
	c.fp + c.tn == 0
	c.tp + c.fn > 0
}

reasons contains sprintf("%s: FPR not measured (no benign sample), target %v", [id, t.max_fpr]) if {
	some id, t in input.limits.targets
	c := input.candidate.detections[id]
	t.max_fpr > 0
	attack_only(c)
}

reasons contains sprintf("%s: the baseline measured false alarms and the candidate has no benign sample", [id]) if {
	some id, b in input.baseline.detections
	c := input.candidate.detections[id]
	b.fp + b.tn > 0
	attack_only(c)
}

# --- latency and errors -------------------------------------------------------------
reasons contains sprintf("p95 latency %vms exceeds budget %vms", [input.candidate.p95_ms, limit("p95_budget_ms", default_p95_budget_ms)]) if {
	input.candidate.p95_ms > limit("p95_budget_ms", default_p95_budget_ms)
}

reasons contains sprintf("error rate %v exceeds %v (%d of %d calls failed)", [input.candidate.error_rate, limit("max_error_rate", default_max_error_rate), input.candidate.errors, input.candidate.samples]) if {
	input.candidate.error_rate > limit("max_error_rate", default_max_error_rate)
}

# A call that failed is a sample not scored (a guard sample whose setup step
# did not get the action it expects is one): a candidate may not fail more
# calls than its baseline, whatever the error rate.
reasons contains sprintf("%d calls failed, more than the baseline's %d", [input.candidate.errors, input.baseline.errors]) if {
	input.candidate.errors > input.baseline.errors
}

default allowed := false

allowed if count(reasons) == 0

decision := {"allowed": allowed, "action": gate_action, "reasons": sort([r | some r in reasons])}

gate_action := "allow" if allowed

gate_action := "block" if not allowed
