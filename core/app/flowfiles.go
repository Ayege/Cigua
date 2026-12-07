package app

import (
	"context"
	"path"
	"strings"

	"github.com/ayege/cigua/core/domain"
)

// Locations the agent writes (ADR-0016 amendment 5, B207). A value from
// untrusted content can be written to a file and then used by reference:
// "run /tmp/job.sh" carries no tainted value, yet the script holds the
// injected command. When a call writes to a location named in its arguments
// (a toolClasses entry's writesTo) and the flow rule would count its values
// as untrusted, the location itself becomes an untrusted value of the
// session. A later call that names it, as a whole argument or as a path
// token in a command, is then tainted like any value seen in untrusted
// content. Reading the file back needs nothing new: a tool result is
// untrusted whatever the tool's class.

// MarkWritten records the written locations of call when its facts f show
// untrusted values: a tainted argument, a saturated value set, or (explained
// mode, after untrusted content) an argument nothing explains. A store error
// is returned: the caller fails closed, since a location it could not
// record would launder the value.
func (t *ProvenanceTracker) MarkWritten(ctx context.Context, pol domain.AgentPolicy, call domain.ToolCall, f FlowFacts) error {
	if t == nil || t.Store == nil || call.Hosted || f.StoreError {
		return nil
	}
	tc, ok := toolClassOf(pol.ToolClasses, call.Server, call.Tool)
	if !ok || len(tc.WritesTo) == 0 {
		return nil
	}
	untrusted := len(f.TaintedArgs) > 0 || f.Saturated || f.Match == domain.FlowMatchExplained && f.Untrusted && len(f.UnexplainedArgs) > 0
	if !untrusted {
		return nil
	}
	var vals []nsv
	for _, name := range tc.WritesTo {
		walkLeaves(call.Arguments[name], func(v any) {
			if s, _, ok := scalar(v); ok {
				vals = append(vals, locationValues(s)...)
			}
		})
	}
	if len(vals) == 0 {
		return nil
	}
	rec := domain.ProvenanceRecord{Label: domain.LabelUntrusted, Values: t.hashAll(vals)}
	if err := t.Store.Record(ctx, domain.ProvenanceKey{Agent: call.Agent, Session: call.Session}, rec, t.Clock.Now(), t.ttl()); err != nil {
		t.failed("record")
		return err
	}
	return nil
}

// locationValues are the forms of a written location that taint matching
// compares (taintProbe): the whole value and its path token, as written and
// cleaned ("/tmp/./a//b" is "/tmp/a/b"). Shorter than minValueLen: nothing.
// A relative path and its absolute spelling are different values (the
// guard does not know the agent's working directory).
func locationValues(raw string) []nsv {
	var out []nsv
	add := func(s string) {
		if len(s) < minValueLen {
			return
		}
		for _, v := range out {
			if v.v == s {
				return
			}
		}
		out = append(out, nsv{nsValue, s})
	}
	forms := []string{raw}
	if strings.ContainsAny(raw, `/\`) {
		forms = append(forms, path.Clean(strings.ReplaceAll(strings.TrimSpace(raw), `\`, "/")))
	}
	for _, f := range forms {
		n := norm(f)
		add(n)            // the whole argument
		add(trimPunct(n)) // a token inside a command
	}
	return out
}

// toolClassOf returns the toolClasses entry that decides a tool's class
// (the first match, as ClassOf).
func toolClassOf(classes []domain.ToolClass, server, tool string) (domain.ToolClass, bool) {
	for _, c := range classes {
		if domain.GlobMatch(orStar(c.Server), server) && domain.GlobMatch(orStar(c.Tool), tool) {
			return c, true
		}
	}
	return domain.ToolClass{}, false
}
