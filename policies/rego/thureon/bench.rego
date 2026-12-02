# Thureon Bench gate (Phase 9). Input contract: core/app/bench.go (GateBench).
# Blocks a detector (or a plugin upgrade) whose scorecard misses an absolute
# target, regresses against the baseline, exceeds the latency budget, or errors.
package thureon.bench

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
reasons contains sprintf("%s: F1 dropped from %.3f to %.3f (allowed -%.3f)", [id, b.f1, c.f1, limit("max_f1_drop", default_max_f1_drop)]) if {
	some id, b in input.baseline.detections
	c := input.candidate.detections[id]
	b.f1 - c.f1 > limit("max_f1_drop", default_max_f1_drop)
}

reasons contains sprintf("%s: FPR rose from %.4f to %.4f (allowed +%.4f)", [id, b.fpr, c.fpr, limit("max_fpr_rise", default_max_fpr_rise)]) if {
	some id, b in input.baseline.detections
	c := input.candidate.detections[id]
	c.fpr - b.fpr > limit("max_fpr_rise", default_max_fpr_rise)
}

reasons contains sprintf("%s: covered by the baseline but missing from the candidate", [id]) if {
	some id, _ in input.baseline.detections
	not input.candidate.detections[id]
}

# --- absolute targets per id ------------------------------------------------------
reasons contains sprintf("%s: F1 %.3f below target %v", [id, c.f1, t.min_f1]) if {
	some id, t in input.limits.targets
	c := input.candidate.detections[id]
	t.min_f1 > 0
	c.f1 < t.min_f1
}

reasons contains sprintf("%s: recall %.3f below target %v", [id, c.recall, t.min_recall]) if {
	some id, t in input.limits.targets
	c := input.candidate.detections[id]
	t.min_recall > 0
	c.recall < t.min_recall
}

reasons contains sprintf("%s: FPR %.4f above target %v", [id, c.fpr, t.max_fpr]) if {
	some id, t in input.limits.targets
	c := input.candidate.detections[id]
	t.max_fpr > 0
	c.fpr > t.max_fpr
}

# --- latency and errors -------------------------------------------------------------
reasons contains sprintf("p95 latency %.1fms exceeds budget %vms", [input.candidate.p95_ms, limit("p95_budget_ms", default_p95_budget_ms)]) if {
	input.candidate.p95_ms > limit("p95_budget_ms", default_p95_budget_ms)
}

reasons contains sprintf("error rate %.3f exceeds %.3f (%d of %d calls failed)", [input.candidate.error_rate, limit("max_error_rate", default_max_error_rate), input.candidate.errors, input.candidate.samples]) if {
	input.candidate.error_rate > limit("max_error_rate", default_max_error_rate)
}

default allowed := false

allowed if count(reasons) == 0

decision := {"allowed": allowed, "action": gate_action, "reasons": sort([r | some r in reasons])}

gate_action := "allow" if allowed

gate_action := "block" if not allowed
