package console

import (
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/ayege/cigua/adapters/present/activity"
	"github.com/ayege/cigua/api/v1alpha1"
	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
)

// Held is one call in the approvals queue (ADR-0052): what a person needs to
// decide it in under a minute, most urgent first.
type Held struct {
	domain.Approval
	Class      string // the tool's class in the agent's policy; "" when no class names it
	Left       string // time left ("12m"); "" once expired
	Urgent     bool   // expires within UrgentWithin
	Expired    bool
	Hold       activity.HoldView // why the guard held it
	Digest     string            // what the decision log records for the arguments
	Privileged bool              // approving asks to confirm (needsReview)
}

// Decision is a decided approval: who decided, and the reason they gave.
// Who comes from the console's tag in the reason when there is one; any
// holder of an approver key can write that tag, so Key names the key the
// guard recorded whenever it is not Who.
type Decision struct {
	domain.Approval
	Who, Why, Key string
	When          time.Time
}

// Approval filter keys and values.
const (
	keyExpires   = "expires"
	keyApprover  = "approver"
	expiresHour  = "1h"
	approverMe   = "me"
	unclassified = "unclassified"
)

// consoleTag marks a reason the console sent: "[console:alice] reason".
const consoleTag = "[console:"

// ApproverTag is the prefix the console puts on a decision's reason for a
// guard that does not take decided_by, so the guard's record names the
// person behind the console's key. The name cannot close the tag early.
func ApproverTag(user string) string {
	return consoleTag + strings.ReplaceAll(app.PersonName(user), "]", ")") + "] "
}

// splitTag returns the person a console decision names and the reason
// without the tag; other decisions keep their approver and reason. A guard
// that recorded decided_by wrote no tag, so its reason is shown as written.
func splitTag(a domain.Approval) (who, why string) {
	if a.DecidedBy != "" {
		return a.DecidedBy, a.Reason
	}
	if rest, ok := strings.CutPrefix(a.Reason, consoleTag); ok {
		if name, reason, ok := strings.Cut(rest, "] "); ok {
			return name, reason
		}
		if name, ok := strings.CutSuffix(rest, "]"); ok {
			return name, ""
		}
	}
	return a.Approver, a.Reason
}

// argsDigest is what the decision log records for an approval's arguments.
// The arguments here may be masked, so the digest the guard kept comes first.
func argsDigest(a domain.Approval) string {
	if a.Held != nil && a.Held.Event.ArgsDigest != "" {
		return a.Held.Event.ArgsDigest
	}
	return app.ArgsDigest(a.Arguments)
}

// toolClass is the class the agent's first matching AgentPolicy gives the
// tool, as app.ClassOf matches it, or "" when no class names it.
func toolClass(policies []*v1alpha1.AgentPolicy, a domain.Approval) string {
	star := func(s string) string {
		if s == "" {
			return "*"
		}
		return s
	}
	for _, p := range policies {
		if !domain.AgentMatchesAny(p.Spec.Agents, a.Agent) {
			continue
		}
		for _, c := range p.Spec.ToolClasses {
			if domain.GlobMatch(star(c.Server), a.Server) && domain.GlobMatch(star(c.Tool), a.Tool) {
				return string(domain.ToolClassName(c.Class))
			}
		}
	}
	return ""
}

// needsReview reports whether approving a call of this class takes the confirm
// step: a privileged tool, and a tool no class names, which the guard treats
// as privileged (ADR-0016, fail closed).
func needsReview(class string) bool {
	return class == string(domain.ClassPrivileged) || class == ""
}

// classWords say what a tool class means for the person deciding.
var classWords = map[string]string{
	string(domain.ClassRead): "Reads data", string(domain.ClassWrite): "Changes data", string(domain.ClassEgress): "Sends data out",
	string(domain.ClassPrivileged): "Privileged", "": "Not classified",
}

// classLabel is a tool class in words.
func classLabel(c string) string {
	if w, ok := classWords[c]; ok {
		return w
	}
	return upperFirst(c)
}

// left is a time left, short: "<1m", "12m", "3h", "2d".
func left(d time.Duration) string {
	switch {
	case d < time.Minute:
		return "<1m"
	case d < time.Hour:
		return strconv.Itoa(int(d.Minutes())) + "m"
	case d < 48*time.Hour:
		return strconv.Itoa(int(d.Hours())) + "h"
	}
	return strconv.Itoa(int(d.Hours()/24)) + "d"
}

// FilterApprovals builds the queue and the decisions from v (which
// BuildApprovals sorted) and filters them: ?q= (agent, server, tool,
// reason, approver), ?agent= ?tool= ?class= on both lists, ?expires=1h on
// the queue only, ?status= and ?approver=me on decisions only. classes maps
// approval ids to tool classes; me is the signed-in user.
func FilterApprovals(v ApprovalsView, q url.Values, classes map[string]string, me string, now time.Time) ApprovalsView {
	var agents, tools, sts []string
	for _, a := range append(append([]domain.Approval(nil), v.Pending...), v.Decided...) {
		agents, tools = append(agents, a.Agent), append(tools, a.Server+"/"+a.Tool)
	}
	for _, a := range v.Decided {
		sts = append(sts, string(a.Status))
	}
	v.Waiting = len(v.Pending)
	if len(v.Pending) > 0 {
		if d := v.Pending[0].ExpiresAt.Sub(now); d > 0 {
			v.Next = left(d)
		}
	}
	agentOpts := options(q, "agent", agents...)
	for i := range agentOpts {
		agentOpts[i].Label = agentName(agentOpts[i].Value)
	}
	classOpts := options(q, fieldClass, string(domain.ClassPrivileged), string(domain.ClassEgress), string(domain.ClassWrite), string(domain.ClassRead), unclassified)
	for i := range classOpts {
		classOpts[i].Label = classLabel(strings.TrimPrefix(classOpts[i].Value, unclassified))
	}
	v.Filters = newFilterBar("/approvals", "approvals", "Search agent, tool or reason", q,
		FilterSelect{Key: "agent", Label: "Agent", Options: agentOpts, Counted: true, Verbatim: true},
		FilterSelect{Key: "tool", Label: "Tool", Options: options(q, "tool", tools...), Counted: true, Verbatim: true},
		FilterSelect{Key: fieldClass, Label: "Tool class", Options: classOpts},
		FilterSelect{Key: keyExpires, Label: "Expires", Options: []Option{{Value: expiresHour, Label: "Within 1 hour", Selected: q.Get(keyExpires) == expiresHour}}},
		FilterSelect{Key: "status", Label: labelDecision, Options: options(q, "status", sts...)},
		FilterSelect{Key: keyApprover, Label: labelDecidedBy, Options: []Option{{Value: approverMe, Label: "Me", Selected: q.Get(keyApprover) == approverMe}}})
	for i, c := range v.Filters.Chips {
		switch c.Key {
		case "agent":
			names := strings.Split(c.Value, ", ")
			for j, n := range names {
				names[j] = agentName(n)
			}
			v.Filters.Chips[i].Value = strings.Join(names, ", ")
		case fieldClass:
			v.Filters.Chips[i].Value = classLabel(strings.TrimPrefix(c.Value, unclassified))
		case keyExpires:
			v.Filters.Chips[i].Value = "within 1 hour"
		}
	}
	v.Filters.Noun, v.Filters.NounOne = "calls in all", "call in all"
	keys := []string{"q", "agent", "tool", fieldClass, keyExpires, "status", keyApprover}
	v.Filters.Views = viewTabs("/approvals", q, keys,
		ViewTab{Name: "All waiting"},
		ViewTab{Name: "Expiring within 1 hour", Query: url.Values{keyExpires: {expiresHour}}},
		ViewTab{Name: "Privileged tools", Query: url.Values{fieldClass: {string(domain.ClassPrivileged)}}},
		ViewTab{Name: "Decided by me", Query: url.Values{keyApprover: {approverMe}}})
	v.Filters.Total = len(v.Pending) + len(v.Decided)
	both := func(a domain.Approval) bool {
		class := classes[a.ID]
		if class == "" {
			class = unclassified
		}
		return contains(q.Get("q"), a.Agent, a.Server, a.Tool, a.Reason, a.Approver, a.DecidedBy, a.ID) &&
			matchAny(q, "agent", []string{a.Agent}) && matchAny(q, "tool", []string{a.Server + "/" + a.Tool}) && matchAny(q, fieldClass, []string{class})
	}
	decidedOnly := q.Get("status") != "" || q.Get(keyApprover) != ""
	all := v.Pending
	v.Pending = v.Pending[:0:0]
	for _, a := range all {
		if decidedOnly || !both(a) || (q.Get(keyExpires) == expiresHour && a.ExpiresAt.Sub(now) > time.Hour) {
			continue
		}
		v.Pending = append(v.Pending, a)
		h := Held{Approval: a, Class: classes[a.ID], Hold: activity.Hold(a), Digest: argsDigest(a)}
		h.Privileged = needsReview(h.Class)
		if d := a.ExpiresAt.Sub(now); d > 0 {
			h.Left, h.Urgent = left(d), d < UrgentWithin
		} else {
			h.Expired = true
		}
		v.Held = append(v.Held, h)
	}
	dec := v.Decided[:0:0]
	for _, a := range v.Decided {
		who, why := splitTag(a)
		if a.Status == domain.ApprovalExpired && a.Approver == "" {
			// The reason is still the guard's hold reason: nobody decided.
			who, why = "Nobody", "Expired before anyone decided."
		}
		if q.Get(keyExpires) != "" || !both(a) || !match(q, "status", string(a.Status)) || (q.Get(keyApprover) == approverMe && who != me) {
			continue
		}
		dec = append(dec, a)
		when := a.Decided
		if when.IsZero() {
			when = a.Created
		}
		d := Decision{Approval: a, Who: who, Why: why, When: when}
		if a.Approver != who {
			d.Key = a.Approver
		}
		v.Decisions = append(v.Decisions, d)
	}
	v.Decided = dec
	v.Filters.Shown = len(v.Pending) + len(v.Decided)
	return v
}

// Urgent counts the queued calls that expire within UrgentWithin.
func (v ApprovalsView) Urgent() []Held {
	var out []Held
	for _, h := range v.Held {
		if h.Urgent {
			out = append(out, h)
		}
	}
	return out
}
