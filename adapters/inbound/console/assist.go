package console

import (
	"context"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/ayege/cigua/api/v1alpha1"
	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
)

// Helpers that make a page say what to do next: commands filled in with the
// values the page already shows, clearer decision errors, a suggestion for a
// mistyped query field, and the objects that share a searched name.

// IntelStaleAfter is how old the advisory cache may be before the threat
// intel page warns that advisories may be missing.
const IntelStaleAfter = 7 * 24 * time.Hour

// decisionApprove is the approve decision in the POST path.
const decisionApprove = "approve"

// WatchSeconds is how often the approvals page reloads in watch mode.
const WatchSeconds = 30

// shellSafe are the characters a value may hold to be pasted unquoted.
var shellSafe = regexp.MustCompile(`^[A-Za-z0-9._:/@%+=,-]+$`)

// shellArg returns v as one POSIX shell word for a command the user copies,
// or placeholder when v cannot be shown safely. Agent ids and record fields
// come from requests an attacker may shape (T168), so:
//   - anything but printable ASCII (control characters, bidirectional
//     overrides, look-alike letters) is never put in a command;
//   - a value that starts with "-" is not used, since it would read as a flag;
//   - everything else outside a small safe set is single-quoted.
func shellArg(v, placeholder string) string {
	if v == "" || strings.HasPrefix(v, "-") {
		return placeholder
	}
	for _, r := range v {
		if r < 0x20 || r > 0x7e {
			return placeholder
		}
	}
	if shellSafe.MatchString(v) {
		return v
	}
	return "'" + strings.ReplaceAll(v, "'", `'\''`) + "'"
}

// decisionFlash is the message shown after a decision attempt. The guard's
// two common refusals get a sentence that says what happened to the call.
func decisionFlash(decision, id string, err error) string {
	if err == nil {
		return "Approval " + id + ": " + map[string]string{decisionApprove: "approved", "deny": "denied"}[decision]
	}
	msg := err.Error()
	switch {
	case strings.Contains(msg, app.ErrApprovalExpired.Error()):
		return "Approval " + id + " expired before your decision, so the call did not run. It is listed under Recent decisions as expired."
	case strings.Contains(msg, app.ErrApprovalNotPending.Error()):
		return "Approval " + id + " was already decided, so your decision was not recorded. Recent decisions shows who decided it."
	}
	return "Could not " + decision + " " + id + ": " + msg
}

// unknownField matches the store's error for a field it does not know.
var unknownField = regexp.MustCompile(`unknown field "([^"]+)"`)

// fieldNames lists the query fields of a collection (the same registry the
// store answers GET /v1/fields from).
func (s *Server) fieldNames(collection string) []string {
	var out []string
	if collection == collDecisions {
		for _, f := range app.DecisionFields().Fields() {
			out = append(out, f.Name)
		}
		return out
	}
	for _, f := range app.FindingFields(s.Catalog).Fields() {
		out = append(out, f.Name)
	}
	return out
}

// suggestField returns the query with a mistyped field replaced by the
// closest known one, or nil when the error is not about a field or nothing is
// close (at most two edits, and fewer edits than the word is long).
func (s *Server) suggestField(collection, query, errText string) *Link {
	m := unknownField.FindStringSubmatch(errText)
	if m == nil {
		return nil
	}
	bad := strings.ToLower(m[1])
	best, dist := "", 3
	for _, name := range s.fieldNames(collection) {
		if d := editDistance(bad, name); d < dist {
			best, dist = name, d
		}
	}
	if best == "" || dist >= len(bad) {
		return nil
	}
	term := regexp.MustCompile(`(?i)(^|[\s-])` + regexp.QuoteMeta(m[1]) + `([:<>=~])`)
	fixed := term.ReplaceAllString(query, "${1}"+best+"${2}")
	if fixed == query {
		return nil
	}
	return &Link{Label: best, Href: qset(url.Values{}, "q", fixed)}
}

// editDistance is the Levenshtein distance between two short strings.
func editDistance(a, b string) int {
	prev := make([]int, len(b)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(a); i++ {
		cur := make([]int, len(b)+1)
		cur[0] = i
		for j := 1; j <= len(b); j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			cur[j] = min(prev[j]+1, cur[j-1]+1, prev[j-1]+cost)
		}
		prev = cur
	}
	return prev[len(b)]
}

// named returns the pages of the agent policies, routes and campaigns called
// name. Every href is a fixed console path.
func (s *Server) named(ctx context.Context, name string) []Link {
	if name == "" {
		return nil
	}
	snap := s.Data.Snapshot(ctx, NeedConfig)
	var out []Link
	for _, p := range snap.AgentPolicies {
		if strings.EqualFold(p.Name, name) {
			out = append(out, Link{Label: "AgentPolicy " + p.Name, Href: "/agents/" + url.PathEscape(p.Name)})
		}
	}
	for _, g := range snap.Routes {
		if strings.EqualFold(g.Name, name) {
			out = append(out, Link{Label: "Route " + g.Name, Href: "/routes/" + url.PathEscape(g.Name)})
		}
	}
	for _, c := range snap.Campaigns {
		if strings.EqualFold(c.Name, name) {
			out = append(out, Link{Label: "Campaign " + c.Name, Href: "/redteam/" + url.PathEscape(c.Name)})
		}
	}
	return out
}

// ConfirmView is the confirm step before approving a privileged tool call.
type ConfirmView struct {
	Approval domain.Approval
	Reason   string // what the approver typed on the first step
	Watch    bool   // return to the approvals page in watch mode
}

// privilegedCall reports whether a policy that names the agent classes the
// call's tool as privileged (ADR-0016), by the first class that matches, as
// app.ClassOf does. A tool no class names is privileged to the guard (fail
// closed), but not here: asking to confirm every call of a policy without
// classes would teach approvers to click through.
func privilegedCall(policies []*v1alpha1.AgentPolicy, a domain.Approval) bool {
	star := func(s string) string {
		if s == "" {
			return "*"
		}
		return s
	}
	for _, p := range policies {
		names := false
		for _, g := range p.Spec.Agents {
			if domain.GlobMatch(g, a.Agent) {
				names = true
				break
			}
		}
		if !names {
			continue
		}
		for _, c := range p.Spec.ToolClasses {
			if domain.GlobMatch(star(c.Server), a.Server) && domain.GlobMatch(star(c.Tool), a.Tool) {
				return domain.ToolClassName(c.Class) == domain.ClassPrivileged
			}
		}
	}
	return false
}

// pendingPrivileged returns the pending approval id when its tool is classed
// privileged. Any failure to find out means no confirm step: the guard still
// decides whether the approval is valid.
func (s *Server) pendingPrivileged(ctx context.Context, id string) (domain.Approval, bool) {
	as, err := s.Data.Approvals(ctx)
	if err != nil {
		return domain.Approval{}, false
	}
	for _, a := range BuildApprovals(as).Pending {
		if a.ID == id {
			return a, privilegedCall(s.Data.Snapshot(ctx, NeedConfig).AgentPolicies, a)
		}
	}
	return domain.Approval{}, false
}
