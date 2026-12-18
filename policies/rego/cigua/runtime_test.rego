package cigua.runtime_test

import rego.v1

import data.cigua.runtime

profile := {"default_action": "block", "failure_mode": "open", "rules": {"CG-DLP-001": {"enabled": true, "action": "redact", "threshold": 0.7}}}

test_no_detections_allows if {
	runtime.decision.action == "allow" with input as {"profile": profile, "detections": [], "failed_detectors": []}
}

test_injection_blocks_by_default if {
	d := runtime.decision with input as {"profile": profile, "detections": [{"id": "CG-PI-001", "score": 0.9}], "failed_detectors": []}
	d.action == "block"
	d.fired == ["CG-PI-001"]
}

test_dlp_redacts_above_threshold if {
	runtime.decision.action == "redact" with input as {"profile": profile, "detections": [{"id": "CG-DLP-001", "score": 0.8}], "failed_detectors": []}
}

test_below_threshold_allows if {
	runtime.decision.action == "allow" with input as {"profile": profile, "detections": [{"id": "CG-DLP-001", "score": 0.6}], "failed_detectors": []}
}

test_strictest_wins if {
	runtime.decision.action == "block" with input as {"profile": profile, "detections": [{"id": "CG-DLP-001", "score": 0.8}, {"id": "CG-PI-001", "score": 0.9}], "failed_detectors": []}
}

test_failure_closed_blocks if {
	p := object.union(profile, {"failure_mode": "closed"})
	runtime.decision.action == "block" with input as {"profile": p, "detections": [], "failed_detectors": ["slow"]}
}

test_failure_open_flags if {
	runtime.decision.action == "flag" with input as {"profile": profile, "detections": [], "failed_detectors": ["slow"]}
}

test_disabled_rule_ignored if {
	p := object.union(profile, {"rules": {"CG-PI-001": {"enabled": false, "action": "block", "threshold": 0}}})
	runtime.decision.action == "allow" with input as {"profile": p, "detections": [{"id": "CG-PI-001", "score": 1}], "failed_detectors": []}
}

test_oversize_failure_blocks_even_when_open if {
	d := runtime.decision with input as {"profile": profile, "detections": [], "failed_detectors": ["x"], "content": {"bytes": 70000, "window_bytes": 65536}}
	d.action == "block"
}

test_small_failure_keeps_failure_mode if {
	d := runtime.decision with input as {"profile": profile, "detections": [], "failed_detectors": ["x"], "content": {"bytes": 100, "window_bytes": 65536}}
	d.action == "flag"
}

# k-of-n ensembles (min_detectors): a low threshold over two detectors.
ensemble_profile := object.union(profile, {"rules": {"CG-PI-001": {"enabled": true, "action": "block", "threshold": 0.3, "min_detectors": 2}}})

test_quorum_met_fires if {
	d := runtime.decision with input as {"profile": ensemble_profile, "failed_detectors": [], "detections": [
		{"id": "CG-PI-001", "score": 0.35, "detector": "ml"},
		{"id": "CG-PI-001", "score": 0.4, "detector": "second"},
	]}
	d.action == "block"
	d.fired == ["CG-PI-001"]
}

test_quorum_not_met_explains if {
	d := runtime.decision with input as {"profile": ensemble_profile, "failed_detectors": [], "detections": [
		{"id": "CG-PI-001", "score": 0.95, "detector": "ml"},
		{"id": "CG-PI-001", "score": 0.1, "detector": "second"},
	]}
	d.action == "allow"
	"CG-PI-001 below quorum: 1 of 2 detectors agree" in d.reasons
}

test_same_detector_counts_once if {
	d := runtime.decision with input as {"profile": ensemble_profile, "failed_detectors": [], "detections": [
		{"id": "CG-PI-001", "score": 0.9, "detector": "ml"},
		{"id": "CG-PI-001", "score": 0.8, "detector": "ml"},
	]}
	d.action == "allow"
}

test_default_quorum_is_any_detector if {
	p := object.union(profile, {"rules": {"CG-PI-001": {"enabled": true, "action": "block", "threshold": 0.5}}})
	runtime.decision.action == "block" with input as {"profile": p, "failed_detectors": [], "detections": [{"id": "CG-PI-001", "score": 0.6, "detector": "ml"}]}
}

# CG-MT-004 (B505): a session past its identity's bound. An identified
# caller gets the profile's default action (fail closed); the anonymous
# identity, which every caller without an identity shares, is flagged, so
# one client's flood does not block the others; a rule for CG-MT-004 sets
# the action for both.
bound := [{"id": "CG-MT-004", "score": 1, "detector": "cigua-session"}]

test_session_bound_blocks_an_identified_caller if {
	d := runtime.decision with input as {"profile": profile, "detections": bound, "failed_detectors": [], "session": {"anonymous": false}}
	d.action == "block"
	d.fired == ["CG-MT-004"]
}

test_session_bound_flags_the_anonymous_identity if {
	d := runtime.decision with input as {"profile": profile, "detections": bound, "failed_detectors": [], "session": {"anonymous": true}}
	d.action == "flag"
	d.fired == ["CG-MT-004"]
}

test_session_bound_rule_sets_the_action if {
	p := object.union(profile, {"rules": {"CG-MT-004": {"enabled": true, "action": "block", "threshold": 0.5}}})
	runtime.decision.action == "block" with input as {"profile": p, "detections": bound, "failed_detectors": [], "session": {"anonymous": true}}
}
