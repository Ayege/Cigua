package cigua.ci_test

import rego.v1

import data.cigua.ci

test_high_fails_at_high if {
	not ci.decision.allowed with input as {"profile": {"fail_on": "high"}, "findings": [{"detection_id": "CG-SC-001", "severity": "critical", "location": "m.pkl", "source": "picklescan"}], "failed_scanners": []}
}

test_medium_passes_at_high if {
	ci.decision.allowed with input as {"profile": {"fail_on": "high"}, "findings": [{"detection_id": "X", "severity": "medium", "location": "a", "source": "s"}], "failed_scanners": []}
}

test_failed_scanner_fails if {
	not ci.decision.allowed with input as {"profile": {"fail_on": "high"}, "findings": [], "failed_scanners": ["modelscan"]}
}

ruled(severity, rule) := {
	"target": {"kind": "path", "ref": "m.pkl"},
	"profile": {"fail_on": "high", "default_action": "flag", "rules": {"CG-SC-001": rule}},
	"findings": [{"detection_id": "CG-SC-001", "severity": severity, "location": "m.pkl", "source": "pickle"}],
	"failed_scanners": [],
}

test_a_rule_that_does_not_stop_takes_the_finding_out if {
	every r in [{"enabled": false, "action": "block", "action_set": false}, {"enabled": true, "action": "flag", "action_set": true}, {"enabled": true, "action": "allow", "action_set": true}] {
		d := ci.decision with input as ruled("critical", r)
		d.allowed
		d.reasons == []
		d.waived_ids == ["CG-SC-001"]
		count(d.waived) == 1
	}
	d := ci.decision with input as ruled("critical", {"enabled": false, "action": "block"})
	d.waived == ["critical CG-SC-001 at m.pkl (pickle): rule disabled"]
}

test_a_rule_that_stops_keeps_the_finding_in if {
	every a in ["redact", "require_approval", "block"] {
		d := ci.decision with input as ruled("high", {"enabled": true, "action": a, "action_set": true})
		not d.allowed
		d.waived == []
	}
}

# A rule with a threshold and no action holds the default action.
test_an_action_the_rule_does_not_write_decides_nothing if {
	every a in ["allow", "flag"] {
		d := ci.decision with input as ruled("critical", {"enabled": true, "action": a, "action_set": false})
		not d.allowed
		d.waived_ids == []
	}
}

# A scan of a live endpoint reports under the ids of the guard's detectors.
test_a_rule_for_traffic_does_not_excuse_an_endpoint if {
	every kind in ["endpoint", "url"] {
		every r in [{"enabled": false, "action": "block", "action_set": true}, {"enabled": true, "action": "flag", "action_set": true}] {
			d := ci.decision with input as object.union(ruled("critical", r), {"target": {"kind": kind, "ref": "https://model.example"}})
			not d.allowed
			d.waived_ids == []
		}
	}
}

# The default action is for traffic: flag does not open the gate.
test_without_a_rule_fail_on_decides if {
	d := ci.decision with input as object.union(ruled("high", {}), {"profile": {"fail_on": "high", "default_action": "flag", "rules": {"CG-SC-010": {"enabled": false, "action": "flag"}}}})
	not d.allowed
	d.waived_ids == []
}

test_fail_on_stays_the_floor if {
	d := ci.decision with input as ruled("medium", {"enabled": true, "action": "block", "action_set": true})
	d.allowed
	d.waived == []
}

# A rule speaks for findings, not for a scanner that failed or a house rule.
test_a_rule_does_not_excuse_a_failed_scanner if {
	off := ruled("high", {"enabled": false, "action": "flag"})
	ci.decision.allowed with input as off
	not ci.decision.allowed with input as object.union(off, {"failed_scanners": ["pickle"]})
	not ci.decision.allowed with input as off with data.cigua.custom.violations as {{"message": "no"}}
}
