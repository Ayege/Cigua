package app

import (
	"context"
	"slices"

	"github.com/ayege/cigua/core/domain"
)

// Approved tool definitions (ADR-0083): a policy names the digest of the
// definition a person reviewed, and a call to a tool whose definition the
// session was given in another form, or was never given, waits for a person.
// The record is the guard's own, beside the one of callorder.go. Rego decides
// what each state does.

// Namespaces of the record, under domain.LabelGuard.
const (
	nsDefined   byte = 'd' // the session was given an approved definition of the tool
	nsRedefined byte = 'x' // and one that no approved digest matches
)

// listed reports whether pol approves a definition of the tool.
func listed(pol domain.AgentPolicy, server, tool string) bool {
	return slices.ContainsFunc(pol.Definitions, func(d domain.ToolDefinition) bool { return d.Names(server, tool) })
}

// definitionState is what is known of a call's tool before the record is read.
func definitionState(pol domain.AgentPolicy, call domain.ToolCall) string {
	switch {
	case len(pol.Definitions) == 0:
		return ""
	case listed(pol, call.Server, call.Tool):
		return domain.DefinitionUnseen
	}
	return domain.DefinitionUnlisted
}

// RecordDefinitions keeps how the definitions the session was given compare
// with the ones pol approves. in names the caller, its session and the server
// the definitions came from. asked says that they are the definitions the agent
// works with: a request's own, or the answer to a listing request. Of others
// only a changed one counts. It returns the definitions that differ and were
// not seen to before, and an error when they could not be kept: the session
// must then not be given them.
func (t *ProvenanceTracker) RecordDefinitions(ctx context.Context, pol domain.AgentPolicy, in domain.ToolCall, defs []domain.ToolDefinition, asked bool) ([]domain.ToolDefinition, error) {
	if t == nil || t.Store == nil || !ordered(in.Session, in.SessionSource) {
		return nil, nil // no record: a call to a listed tool is held
	}
	var differ []domain.ToolDefinition
	var redefined, defined []domain.ValueHash
	for _, d := range defs {
		if !listed(pol, in.Server, d.Tool) {
			continue
		}
		v := refValue(domain.ToolRef{Server: in.Server, Tool: d.Tool}, "")
		same := func(a domain.ToolDefinition) bool { return a.Names(in.Server, d.Tool) && a.Digest == d.Digest }
		if !slices.ContainsFunc(pol.Definitions, same) {
			differ, redefined = append(differ, d), append(redefined, t.hash(nsRedefined, v))
		} else if asked {
			defined = append(defined, t.hash(nsDefined, v))
		}
	}
	key := domain.ProvenanceKey{Agent: in.Agent, Session: in.Session}
	if len(differ) == 0 {
		t.recordGuard(ctx, key, defined)
		return nil, nil
	}
	now := t.Clock.Now()
	seen, err := t.Store.Lookup(ctx, key, redefined, now)
	if err != nil {
		t.failed("lookup")
		return nil, err
	}
	// The changed ones first: a full record keeps what comes first.
	err = t.Store.Record(ctx, key, domain.ProvenanceRecord{Label: domain.LabelGuard, Values: slices.Concat(redefined, defined)}, now, t.ttl())
	if err != nil {
		t.failed("record")
		return nil, err
	}
	var news []domain.ToolDefinition
	for i, d := range differ {
		if seen.Labels[redefined[i]]&domain.LabelGuard == 0 {
			news = append(news, d)
		}
	}
	return news, nil
}

// guardProbes ask the guard's own record of a call's session what the policy's
// order rules and approved definitions need to know.
type guardProbes struct {
	refs       []domain.ToolRef // the order rules' prerequisites
	hashes     []domain.ValueHash
	definition string // definitionState
}

func (t *ProvenanceTracker) guardProbes(pol domain.AgentPolicy, call domain.ToolCall) guardProbes {
	p := guardProbes{definition: definitionState(pol, call)}
	if !ordered(call.Session, call.SessionSource) {
		return p
	}
	p.refs = prerequisites(pol)
	for _, r := range p.refs {
		p.hashes = append(p.hashes, t.hash(nsAnswered, refValue(r, "")))
	}
	if p.definition == domain.DefinitionUnseen {
		v := refValue(domain.ToolRef{Server: call.Server, Tool: call.Tool}, "")
		p.hashes = append(p.hashes, t.hash(nsRedefined, v), t.hash(nsDefined, v))
	}
	return p
}

// read takes the answers from the session's own view.
func (p guardProbes) read(own domain.ProvenanceView, f *FlowFacts) {
	has := func(h domain.ValueHash) bool { return own.Labels[h]&domain.LabelGuard != 0 }
	for i, r := range p.refs {
		if i < len(p.hashes) && has(p.hashes[i]) {
			f.Answered = append(f.Answered, r)
		}
	}
	if d := p.hashes[min(len(p.refs), len(p.hashes)):]; len(d) == 2 {
		switch {
		case has(d[0]):
			f.Definition = domain.DefinitionChanged
		case has(d[1]) && own.Saturated&domain.LabelGuard == 0:
			// A full record may have lost a change.
			f.Definition = domain.DefinitionApproved
		}
	}
}
