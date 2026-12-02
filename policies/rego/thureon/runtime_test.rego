package thureon.runtime_test

import rego.v1

import data.thureon.runtime

profile := {"default_action": "block", "failure_mode": "open", "rules": {"TH-DLP-001": {"enabled": true, "action": "redact", "threshold": 0.7}}}

test_no_detections_allows if {
	runtime.decision.action == "allow" with input as {"profile": profile, "detections": [], "failed_detectors": []}
}

test_injection_blocks_by_default if {
	d := runtime.decision with input as {"profile": profile, "detections": [{"id": "TH-PI-001", "score": 0.9}], "failed_detectors": []}
	d.action == "block"
	d.fired == ["TH-PI-001"]
}

test_dlp_redacts_above_threshold if {
	runtime.decision.action == "redact" with input as {"profile": profile, "detections": [{"id": "TH-DLP-001", "score": 0.8}], "failed_detectors": []}
}

test_below_threshold_allows if {
	runtime.decision.action == "allow" with input as {"profile": profile, "detections": [{"id": "TH-DLP-001", "score": 0.6}], "failed_detectors": []}
}

test_strictest_wins if {
	runtime.decision.action == "block" with input as {"profile": profile, "detections": [{"id": "TH-DLP-001", "score": 0.8}, {"id": "TH-PI-001", "score": 0.9}], "failed_detectors": []}
}

test_failure_closed_blocks if {
	p := object.union(profile, {"failure_mode": "closed"})
	runtime.decision.action == "block" with input as {"profile": p, "detections": [], "failed_detectors": ["slow"]}
}

test_failure_open_flags if {
	runtime.decision.action == "flag" with input as {"profile": profile, "detections": [], "failed_detectors": ["slow"]}
}

test_disabled_rule_ignored if {
	p := object.union(profile, {"rules": {"TH-PI-001": {"enabled": false, "action": "block", "threshold": 0}}})
	runtime.decision.action == "allow" with input as {"profile": p, "detections": [{"id": "TH-PI-001", "score": 1}], "failed_detectors": []}
}

test_oversize_failure_blocks_even_when_open if {
	d := runtime.decision with input as {"profile": profile, "detections": [], "failed_detectors": ["x"], "content": {"bytes": 70000, "window_bytes": 65536}}
	d.action == "block"
}

test_small_failure_keeps_failure_mode if {
	d := runtime.decision with input as {"profile": profile, "detections": [], "failed_detectors": ["x"], "content": {"bytes": 100, "window_bytes": 65536}}
	d.action == "flag"
}
