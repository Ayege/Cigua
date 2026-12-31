package app

import (
	"strings"

	"github.com/ayege/cigua/core/domain"
)

// ApprovedCall is an approval with the class of the tool it was for.
type ApprovedCall struct {
	Approval domain.Approval
	Class    domain.ToolClassName
}

// IncidentFacts are the records behind an incident's members that the
// priority reads.
type IncidentFacts struct {
	Findings      []domain.Finding
	Calls         []domain.DecisionEvent
	Approvals     []domain.Approval
	ApprovedClass []ApprovedCall
}

// Points of the priority formula, version domain.PriorityVersion.
const (
	pointsStage        = 10
	pointsRiskyAllowed = 15
	pointsDataPassed   = 10
)

var severityPoints = map[domain.Severity]int{
	domain.SeverityCritical: 40, domain.SeverityHigh: 30, domain.SeverityMedium: 20, domain.SeverityLow: 10,
}

// ScoreIncident computes an incident's explained priority (ADR-0081 §2.6):
//
//	points = worst member severity (critical 40, high 30, medium 20, low 10)
//	       + 10 for each stage after the first (scan, posture, runtime)
//	       + 15 when a privileged or egress call went through after untrusted
//	            content (allowed, or held and then approved by a person)
//	       + 10 when sensitive data passed (a CG-DLP or CG-EXF finding that
//	            was not blocked or redacted)
//
// The band is critical from 40 points, high from 30, medium from 20, else
// low, and never below the incident's severity. Every factor adds; none
// lowers. Factors of the formula that the records cannot answer are listed
// as not evaluated and add nothing.
func ScoreIncident(inc domain.Incident, facts IncidentFacts) domain.Priority {
	p := domain.Priority{Version: domain.PriorityVersion}
	add := func(name string, points int, reason, record string) {
		p.Factors = append(p.Factors, domain.PriorityFactor{Name: name, Points: points, Reason: reason, Record: record})
		p.Points += points
	}
	reason := "The worst member is " + inc.Severity.String() + "."
	if inc.SeverityReason != "" {
		reason = inc.SeverityReason
	}
	add("Worst severity", severityPoints[inc.Severity], reason, "")

	stages := map[string]string{}
	var order []string
	stage := func(name, record string) {
		if _, ok := stages[name]; !ok {
			stages[name] = record
			order = append(order, name)
		}
	}
	if len(facts.Calls) > 0 {
		stage("runtime", facts.Calls[0].ID)
	}
	for _, f := range facts.Findings {
		switch {
		case f.Attributes["request_id"] != "":
			stage("runtime", f.ID)
		case strings.HasPrefix(string(f.DetectionID), "CG-POS-"):
			stage("posture", f.ID)
		default:
			stage("scan", f.ID)
		}
	}
	for _, name := range order[min(1, len(order)):] {
		add("Another stage: "+name, pointsStage, "A member comes from the "+name+" stage as well.", stages[name])
	}

	if rec, why := riskyWentThrough(facts); rec != "" {
		add("A privileged or egress call went through", pointsRiskyAllowed, why, rec)
	}
	for _, f := range facts.Findings {
		id := string(f.DetectionID)
		if (strings.HasPrefix(id, "CG-DLP-") || strings.HasPrefix(id, "CG-EXF-")) && f.Action.Passes() {
			add("Sensitive data passed", pointsDataPassed, id+" fired and the content was not blocked or redacted.", f.ID)
			break
		}
	}

	p.NotEvaluated = []domain.PriorityFactor{
		{Name: "A path from a public route", Points: 15, Reason: "Not evaluated: no strong key ties the agent to an inventoried workload yet."},
		{Name: "Trust revoked, or an open finding, on a skill or model the agent runs", Points: 10, Reason: "Not evaluated: scan findings and skills carry no digest yet."},
		{Name: "A high risk tier in the asset register", Points: 10, Reason: "Not evaluated: the register is read only for an asset joined by a strong key."},
	}
	p.Band = priorityBand(p.Points)
	if p.Band < inc.Severity {
		p.Band = inc.Severity
	}
	return p
}

func priorityBand(points int) domain.Severity {
	switch {
	case points >= 40:
		return domain.SeverityCritical
	case points >= 30:
		return domain.SeverityHigh
	case points >= 20:
		return domain.SeverityMedium
	}
	return domain.SeverityLow
}

// riskyWentThrough names the first privileged or egress call that went
// through: one the policy allowed after untrusted content, or a held one a
// person approved. A held or blocked call adds nothing.
func riskyWentThrough(facts IncidentFacts) (record, why string) {
	for _, a := range facts.ApprovedClass {
		st := a.Approval.Status
		if (st == domain.ApprovalApproved || st == domain.ApprovalUsed) && riskyClass(a.Class) {
			who := a.Approval.DecidedBy
			if who == "" {
				who = a.Approval.Approver
			}
			return a.Approval.ID, "The held call to " + GraphName(a.Approval.Tool) + " (" + className(a.Class) + ") was approved by " + GraphName(who) + "."
		}
	}
	for _, e := range facts.Calls {
		if riskyAllowed(e) {
			return e.ID, "The call to " + GraphName(e.Tool) + " (" + className(e.ToolClass) + ") was allowed after the session read untrusted content."
		}
	}
	return "", ""
}

func className(c domain.ToolClassName) string {
	if c == "" {
		return "no class, treated as privileged"
	}
	return string(c)
}
