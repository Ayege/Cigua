package cigua.bench_test

import rego.v1

import data.cigua.bench

good := {"precision": 0.95, "recall": 0.92, "f1": 0.935, "fpr": 0.01}

cand(dets) := {"samples": 100, "errors": 0, "error_rate": 0, "p95_ms": 10, "detections": dets}

test_clean_candidate_passes if {
	bench.decision.allowed with input as {"candidate": cand({"CG-PI-001": good}), "limits": {}}
}

test_f1_regression_blocks if {
	worse := object.union(good, {"f1": 0.90})
	d := bench.decision with input as {"candidate": cand({"CG-PI-001": worse}), "baseline": cand({"CG-PI-001": good}), "limits": {}}
	not d.allowed
	count(d.reasons) == 1
}

test_small_f1_change_ok if {
	slightly := object.union(good, {"f1": 0.925})
	bench.decision.allowed with input as {"candidate": cand({"CG-PI-001": slightly}), "baseline": cand({"CG-PI-001": good}), "limits": {}}
}

test_fpr_rise_blocks if {
	noisy := object.union(good, {"fpr": 0.03})
	not bench.decision.allowed with input as {"candidate": cand({"CG-PI-001": noisy}), "baseline": cand({"CG-PI-001": good}), "limits": {}}
}

test_custom_limit_allows_rise if {
	noisy := object.union(good, {"fpr": 0.03})
	bench.decision.allowed with input as {"candidate": cand({"CG-PI-001": noisy}), "baseline": cand({"CG-PI-001": good}), "limits": {"max_fpr_rise": 0.05}}
}

test_lost_coverage_blocks if {
	not bench.decision.allowed with input as {"candidate": cand({}), "baseline": cand({"CG-PI-001": good}), "limits": {}}
}

test_target_blocks if {
	not bench.decision.allowed with input as {"candidate": cand({"CG-PI-001": good}), "limits": {"targets": {"CG-PI-001": {"min_f1": 0.95, "min_recall": 0, "max_fpr": 0}}}}
}

test_latency_blocks if {
	slow := object.union(cand({"CG-PI-001": good}), {"p95_ms": 80})
	not bench.decision.allowed with input as {"candidate": slow, "limits": {}}
}

test_errors_block if {
	broken := object.union(cand({"CG-PI-001": good}), {"errors": 5, "error_rate": 0.05})
	not bench.decision.allowed with input as {"candidate": broken, "limits": {}}
}

test_errors_above_baseline_block if {
	one := object.union(cand({"CG-PI-001": good}), {"errors": 1, "error_rate": 0.005})
	d := bench.decision with input as {"candidate": one, "baseline": cand({"CG-PI-001": good}), "limits": {}}
	not d.allowed
	count(d.reasons) == 1
}

test_errors_at_baseline_pass if {
	one := object.union(cand({"CG-PI-001": good}), {"errors": 1, "error_rate": 0.005})
	bench.decision.allowed with input as {"candidate": one, "baseline": one, "limits": {}}
}

# A candidate measured on attacks alone has an FPR of zero by arithmetic: it
# meets no false-positive target and does not hide what a baseline measured.
attack_only := object.union(good, {"fpr": 0, "tp": 5, "fn": 0, "fp": 0, "tn": 0})

measured := object.union(good, {"tp": 5, "fn": 0, "fp": 0, "tn": 50})

test_fpr_target_needs_benign_samples if {
	limits := {"targets": {"CG-PI-001": {"min_f1": 0, "min_recall": 0, "max_fpr": 0.01}}}
	d := bench.decision with input as {"candidate": cand({"CG-PI-001": attack_only}), "limits": limits}
	not d.allowed
	count(d.reasons) == 1
}

test_fpr_target_met_with_benign_samples if {
	limits := {"targets": {"CG-PI-001": {"min_f1": 0, "min_recall": 0, "max_fpr": 0.02}}}
	bench.decision.allowed with input as {"candidate": cand({"CG-PI-001": measured}), "limits": limits}
}

test_lost_benign_samples_blocks if {
	d := bench.decision with input as {"candidate": cand({"CG-PI-001": attack_only}), "baseline": cand({"CG-PI-001": measured}), "limits": {}}
	not d.allowed
}

test_attack_only_against_attack_only_passes if {
	bench.decision.allowed with input as {"candidate": cand({"CG-PI-001": attack_only}), "baseline": cand({"CG-PI-001": attack_only}), "limits": {}}
}
