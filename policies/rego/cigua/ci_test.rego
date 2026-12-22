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

# What was accepted before the scan, and exceptions written by hand.

finding(fp, severity) := {
	"detection_id": "CG-SC-001", "severity": severity, "location": "models/a.pkl", "path": "models/a.pkl",
	"source": "pickle", "fingerprint": fp, "known": "", "note": "",
}

scan(findings, extra) := object.union({
	"target": {"kind": "path", "ref": "."},
	"profile": {"fail_on": "high", "default_action": "flag", "rules": {}},
	"findings": findings, "failed_scanners": [],
	"date": "2026-12-20", "since": "", "exceptions": [],
}, extra)

exception(extra) := object.union({
	"id": "CG-SC-001", "path": "models/a.pkl", "fingerprint": "",
	"reason": "vendor model, reviewed", "owner": "ml-platform", "expires": "2027-03-01",
}, extra)

test_a_baselined_finding_does_not_fail_and_is_listed if {
	f := object.union(finding("f1", "critical"), {"known": "baseline"})
	d := ci.decision with input as scan([f], {})
	d.allowed
	d.waived == ["critical CG-SC-001 at models/a.pkl (pickle): baseline"]
	d.waived_ids == ["CG-SC-001"]
}

test_a_finding_that_existed_at_the_revision_does_not_fail if {
	f := object.union(finding("f1", "critical"), {"known": "existing"})
	d := ci.decision with input as scan([f], {"since": "main"})
	d.allowed
	d.waived == ["critical CG-SC-001 at models/a.pkl (pickle): existing at main"]
}

test_a_changed_file_fails_and_says_how_to_accept_it_again if {
	f := object.union(finding("f1", "critical"), {"note": "file_changed"})
	d := ci.decision with input as scan([f], {})
	not d.allowed
	d.reasons == ["critical CG-SC-001 at models/a.pkl (pickle) [the file changed since the baseline: run cigua baseline to accept it again]"]
}

test_more_findings_than_the_baseline_counts_fail if {
	f := object.union(finding("f1", "critical"), {"note": "over_count"})
	d := ci.decision with input as scan([f], {})
	not d.allowed
	d.reasons == ["critical CG-SC-001 at models/a.pkl (pickle) [more findings like this than the baseline holds]"]
}

test_a_baseline_does_not_excuse_an_endpoint if {
	f := object.union(finding("f1", "critical"), {"known": "baseline"})
	not ci.decision.allowed with input as scan([f], {"target": {"kind": "endpoint", "ref": "https://m.example"}})
}

test_a_baseline_does_not_excuse_a_failed_scanner if {
	f := object.union(finding("f1", "critical"), {"known": "baseline"})
	not ci.decision.allowed with input as scan([f], {"failed_scanners": ["pickle"]})
}

test_an_exception_takes_a_critical_finding_out_and_says_who_and_why if {
	d := ci.decision with input as scan([finding("f1", "critical")], {"exceptions": [exception({})]})
	d.allowed
	d.waived == ["critical CG-SC-001 at models/a.pkl (pickle): exception (owner ml-platform, until 2027-03-01): vendor model, reviewed"]
	d.unused == []
	d.expired == []
	d.applied == [{"fingerprint": "f1", "id": "CG-SC-001", "path": "models/a.pkl", "owner": "ml-platform", "expires": "2027-03-01", "reason": "vendor model, reviewed"}]
}

test_an_exception_holds_through_its_last_day if {
	ci.decision.allowed with input as scan([finding("f1", "high")], {"exceptions": [exception({"expires": "2026-12-20"})]})
}

test_an_expired_exception_does_not_apply_and_is_named if {
	d := ci.decision with input as scan([finding("f1", "high")], {"exceptions": [exception({"expires": "2026-12-19"})]})
	not d.allowed
	d.expired == ["CG-SC-001 at models/a.pkl: exception of ml-platform expired on 2026-12-19 (vendor model, reviewed)"]
	d.reasons == ["high CG-SC-001 at models/a.pkl (pickle) [exception of ml-platform expired on 2026-12-19]"]
	d.unused == []
	d.applied == []
}

test_an_exception_matches_the_id_and_the_exact_path if {
	every e in [exception({"id": "CG-SC-002"}), exception({"path": "models/b.pkl"}), exception({"path": "models"}), exception({"path": "a.pkl"}), exception({"path": "Models/A.pkl"})] {
		d := ci.decision with input as scan([finding("f1", "high")], {"exceptions": [e]})
		not d.allowed
		count(d.unused) == 1
	}
}

test_an_exception_with_a_fingerprint_covers_that_finding_only if {
	e := exception({"fingerprint": "f1"})
	ci.decision.allowed with input as scan([finding("f1", "high")], {"exceptions": [e]})
	not ci.decision.allowed with input as scan([finding("f2", "high")], {"exceptions": [e]})
	d := ci.decision with input as scan([finding("f1", "high"), finding("f2", "high")], {"exceptions": [e]})
	not d.allowed
	count(d.reasons) == 1
}

test_an_exception_without_a_fingerprint_covers_every_finding_of_the_id_in_the_file if {
	ci.decision.allowed with input as scan([finding("f1", "high"), finding("f2", "critical")], {"exceptions": [exception({})]})
}

test_an_unused_exception_is_reported_and_does_not_fail if {
	d := ci.decision with input as scan([], {"exceptions": [exception({})]})
	d.allowed
	d.unused == ["CG-SC-001 at models/a.pkl: exception of ml-platform until 2027-03-01 matches no finding (vendor model, reviewed)"]
}

test_an_exception_is_not_used_up_by_a_finding_below_fail_on if {
	d := ci.decision with input as scan([finding("f1", "low")], {"exceptions": [exception({})]})
	d.allowed
	d.unused == []
	d.waived == []
}

test_an_exception_does_not_excuse_an_endpoint_or_a_failed_scanner if {
	e := exception({})
	not ci.decision.allowed with input as scan([finding("f1", "high")], {"exceptions": [e], "target": {"kind": "endpoint", "ref": "https://m.example"}})
	not ci.decision.allowed with input as scan([finding("f1", "high")], {"exceptions": [e], "failed_scanners": ["pickle"]})
}

test_the_profile_rule_is_named_before_an_exception_and_the_baseline if {
	f := object.union(finding("f1", "critical"), {"known": "baseline"})
	d := ci.decision with input as scan([f], {"exceptions": [exception({})], "profile": {"fail_on": "high", "default_action": "flag", "rules": {"CG-SC-001": {"enabled": true, "action": "flag", "action_set": true}}}})
	d.allowed
	d.waived == ["critical CG-SC-001 at models/a.pkl (pickle): rule flag"]
}

test_two_exceptions_that_both_apply_give_one_answer if {
	es := [exception({"owner": "b", "reason": "second"}), exception({"owner": "a", "reason": "first"})]
	d := ci.decision with input as scan([finding("f1", "high")], {"exceptions": es})
	d.allowed
	count(d.waived) == 1
}

test_a_finding_says_the_name_an_exception_uses_when_the_location_differs if {
	f := object.union(finding("f1", "critical"), {"location": "m.pkl", "path": "services/a/m.pkl", "known": "baseline"})
	d := ci.decision with input as scan([f], {})
	d.waived == ["critical CG-SC-001 at m.pkl (pickle) [path services/a/m.pkl]: baseline"]
	g := object.union(finding("f1", "critical"), {"location": "m.pkl", "path": "services/a/m.pkl"})
	e := ci.decision with input as scan([g], {})
	e.reasons == ["critical CG-SC-001 at m.pkl (pickle) [path services/a/m.pkl]"]
}

test_a_registry_location_is_not_renamed if {
	f := object.union(finding("f1", "critical"), {"location": "hf://acme/m@c/w.bin", "path": "w.bin"})
	d := ci.decision with input as scan([f], {})
	d.reasons == ["critical CG-SC-001 at hf://acme/m@c/w.bin (pickle)"]
}

# A model file that no scanner read (CG-SC-011): low, so the default
# gate and a gate that fails on medium both pass it; a profile that raises it
# fails the scan, and says the severity it was counted at.

unread(extra) := object.union({
	"target": {"kind": "path", "ref": "."},
	"profile": {"fail_on": "medium", "default_action": "flag", "rules": {}},
	"findings": [{"detection_id": "CG-SC-011", "severity": "low", "location": "models/face.mlmodel", "path": "models/face.mlmodel", "source": "cigua", "fingerprint": "u1", "known": "", "note": ""}],
	"failed_scanners": [],
	"date": "2026-12-20", "since": "", "exceptions": [],
}, extra)

raised(level) := {"profile": {"fail_on": "medium", "default_action": "flag", "rules": {"CG-SC-011": {"enabled": true, "action": "flag", "action_set": false, "severity": level}}}}

test_an_unread_file_passes_the_default_gate if {
	ci.decision.allowed with input as unread({"profile": {"fail_on": "high", "default_action": "flag", "rules": {}}})
	ci.decision.allowed with input as unread({})
}

test_a_profile_that_raises_the_severity_fails_the_scan if {
	d := ci.decision with input as unread(raised("medium"))
	not d.allowed
	d.reasons == ["medium CG-SC-011 at models/face.mlmodel (cigua)"]
}

# The severity is the profile's word for this id only, and an empty one is no
# word at all.
test_a_severity_that_is_not_raised_changes_nothing if {
	every level in ["", "low", "info"] {
		ci.decision.allowed with input as unread(raised(level))
	}
	other := {"profile": {"fail_on": "medium", "default_action": "flag", "rules": {"CG-SC-010": {"enabled": true, "action": "flag", "action_set": false, "severity": "critical"}}}}
	ci.decision.allowed with input as unread(other)
}

# A profile never lowers a finding: it would pass with no waiver to report. The
# finding counts at the scanner's severity, and still blocks.
test_a_profile_that_lowers_the_severity_changes_nothing if {
	input_ := ruled("critical", {"enabled": true, "action": "block", "action_set": false, "severity": "low"})
	d := ci.decision with input as input_
	not d.allowed
	count(d.reasons) == 1
	startswith(d.reasons[0], "critical ")
	count(d.waived) == 0
}

# fail_on still decides, so a raised severity below it passes.
test_a_raised_severity_below_fail_on_passes if {
	ci.decision.allowed with input as unread(object.union(raised("medium"), {"profile": {"fail_on": "high", "default_action": "flag", "rules": {"CG-SC-011": {"enabled": true, "action": "flag", "action_set": false, "severity": "medium"}}}}))
}

# The rule that lets a finding through still does, at the raised severity.
test_a_raised_finding_can_be_let_through_by_its_rule if {
	p := {"profile": {"fail_on": "medium", "default_action": "flag", "rules": {"CG-SC-011": {"enabled": true, "action": "flag", "action_set": true, "severity": "high"}}}}
	d := ci.decision with input as unread(p)
	d.allowed
	d.waived == ["high CG-SC-011 at models/face.mlmodel (cigua): rule flag"]
}

# A scan of a live endpoint follows no rule of the profile (ADR-0075).
test_a_severity_does_not_reach_an_endpoint_scan if {
	ci.decision.allowed with input as unread(object.union(raised("critical"), {"target": {"kind": "endpoint", "ref": "https://m"}}))
}
