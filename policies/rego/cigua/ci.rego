# CI / pre-commit gate over scan findings. Input contract:
# core/app.CIGateInput, type-checked against
# policies/schemas/ci_gate_input.json.

# METADATA
# scope: package
# schemas:
#   - input: schema.ci_gate_input
package cigua.ci

import rego.v1

sev := {"unknown": 0, "info": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}

gated contains f if {
	some f in input.findings
	sev[counted(f)] >= sev[input.profile.fail_on]
}

# The severity a finding counts at: the higher of the one the scanner gave it
# and, in a scan of files, the one the profile's rule for its id writes
# (severity). A profile raises a finding that is below its fail_on by default,
# such as a model file that no scanner read (CG-SC-011); it never lowers one,
# since a lowered finding would pass with no waiver to report. An empty
# severity is none.
profile_severity(f) := r.severity if {
	on_files
	r := input.profile.rules[f.detection_id]
	r.enabled
	sev[r.severity] > sev[f.severity]
}

counted(f) := s if {
	s := profile_severity(f)
} else := f.severity

# The profile's own rule for a detection decides here as it does in the guard
# (runtime.rego): a disabled one, or one whose action is allow or flag, reports
# and does not stop. Only an action written for the id does this: a rule
# without one holds the default action, which is for detections in traffic.
# fail_on stays the floor, so block on a finding below it changes nothing.
rule_waiver(f) := "rule disabled" if {
	on_files
	input.profile.rules[f.detection_id].enabled == false
}

rule_waiver(f) := sprintf("rule %s", [r.action]) if {
	on_files
	r := input.profile.rules[f.detection_id]
	r.enabled
	r.action_set
	r.action in {"allow", "flag"}
}

# What a finding was let through for, in this order: a rule of the profile,
# an exception someone wrote and signed with their name, then what was
# accepted before the scan (the baseline file, or the tree at --new-since).
waiver(f) := w if {
	w := rule_waiver(f)
} else := w if {
	w := exception_waiver(f)
} else := w if {
	w := known_waiver(f)
}

exception_waiver(f) := sprintf("exception (owner %s, until %s): %s", [e.owner, e.expires, e.reason]) if {
	on_files
	e := exception_for(f)
}

known_waiver(f) := "baseline" if {
	on_files
	f.known == "baseline"
}

known_waiver(f) := sprintf("existing at %s", [input.since]) if {
	on_files
	f.known == "existing"
	input.since != ""
}

known_waiver(f) := "existing" if {
	on_files
	f.known == "existing"
	input.since == ""
}

# An exception names an id and a path exactly, and, when it carries a
# fingerprint, that one finding. Dates are YYYY-MM-DD, so they compare as
# text; the last day is included.
matches(e, f) if {
	e.id == f.detection_id
	e.path == f.path
	e.fingerprint in {"", f.fingerprint}
}

live(e) if e.expires >= input.date

lapsed(e) if e.expires < input.date

live_matches(f) := {e | some e in input.exceptions; live(e); matches(e, f)}

# Two live exceptions on one finding: the first in sorted order speaks, so
# the answer does not depend on the order of the file.
exception_for(f) := sort(live_matches(f))[0]

# A scan of a live endpoint attacks a model and reports under the ids that the
# guard uses for traffic. A rule that only watches traffic says nothing about
# whether the model may ship with that weakness.
on_files if input.target.kind == "path"

blocking contains f if {
	some f in gated
	not waiver(f)
}

# What a rule took out of the gate is said, so that a passing scan does not
# hide it.
waived contains {"id": f.detection_id, "message": m} if {
	some f in gated
	w := waiver(f)
	m := sprintf("%s %s at %s (%s)%s: %s", [counted(f), f.detection_id, f.location, f.source, named(f), w])
}

# An exception and a baseline entry name a file by its path under the
# repository, which is not the location shown when the scan started in a
# subfolder or at a folder above it. A finding says the name when it differs,
# so that an exception can be written from the output.
named_path(f) := p if {
	p := object.get(f, "path", "")
	p != ""
	p != f.location
	not contains(f.location, "://")
}

named(f) := sprintf(" [path %s]", [named_path(f)]) if named_path(f)

named(f) := "" if not named_path(f)

# A blocking finding says why what was written for it does not hold.
hints(f) := {h |
	f.note == "file_changed"
	h := "the file changed since the baseline: run cigua baseline to accept it again"
} | {h |
	f.note == "over_count"
	h := "more findings like this than the baseline holds"
} | {h |
	some e in input.exceptions
	lapsed(e)
	matches(e, f)
	h := sprintf("exception of %s expired on %s", [e.owner, e.expires])
}

hinted(f) := "" if count(hints(f)) == 0

hinted(f) := sprintf(" [%s]", [concat("; ", sort(hints(f)))]) if count(hints(f)) > 0

reasons contains sprintf("%s %s at %s (%s)%s%s", [counted(f), f.detection_id, f.location, f.source, named(f), hinted(f)]) if some f in blocking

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

# Exceptions that do not hold are said, so that they are cleaned up: one past
# its day, which no longer applies, and one that still applies and matches no
# finding. Neither fails the gate by itself.
expired contains sprintf("%s at %s: exception of %s expired on %s (%s)", [e.id, e.path, e.owner, e.expires, e.reason]) if {
	some e in input.exceptions
	lapsed(e)
}

unused contains sprintf("%s at %s: exception of %s until %s matches no finding (%s)", [e.id, e.path, e.owner, e.expires, e.reason]) if {
	some e in input.exceptions
	live(e)
	not hit(e)
}

hit(e) if {
	some f in input.findings
	matches(e, f)
}

# The exception that covers each finding, by fingerprint, for presenters.
applied contains {"fingerprint": f.fingerprint, "id": e.id, "path": e.path, "owner": e.owner, "expires": e.expires, "reason": e.reason} if {
	some f in input.findings
	on_files
	e := exception_for(f)
}

decision := {
	"allowed": allowed,
	"action": gate_action,
	"reasons": sort([r | some r in reasons]),
	"waived": sort([w.message | some w in waived]),
	"waived_ids": sort({w.id | some w in waived}),
	"expired": sort([x | some x in expired]),
	"unused": sort([x | some x in unused]),
	"applied": sort([x | some x in applied]),
}

gate_action := "allow" if allowed

gate_action := "block" if not allowed
