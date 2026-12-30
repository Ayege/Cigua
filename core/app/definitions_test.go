package app

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/ayege/cigua/core/domain"
)

func defPolicy() domain.AgentPolicy {
	def := func(server, tool, digest string) domain.ToolDefinition {
		return domain.ToolDefinition{ToolRef: domain.ToolRef{Server: server, Tool: tool}, Digest: digest}
	}
	return domain.AgentPolicy{Definitions: []domain.ToolDefinition{def("*", "pay", "v1"), def("*", "pay", "v2"), def("bank", "close", "v1")}}
}

func TestApprovedDefinitions(t *testing.T) {
	ctx := context.Background()
	type step struct {
		session, server, tool, digest string
		asked                         bool
	}
	give := func(digest string) step { return step{"s", "bank", "pay", digest, true} }
	const seen, changed, unseen, unlisted = domain.DefinitionApproved, domain.DefinitionChanged, domain.DefinitionUnseen, domain.DefinitionUnlisted
	for name, tc := range map[string]struct {
		steps []step
		want  string
	}{
		"nothing given":             {nil, unseen},
		"the approved one":          {[]step{give("v1")}, seen},
		"another approved version":  {[]step{give("v1"), give("v2")}, seen},
		"a changed one":             {[]step{give("bad")}, changed},
		"changed later":             {[]step{give("v1"), give("bad")}, changed},
		"changed and changed back":  {[]step{give("bad"), give("v1")}, changed},
		"in another session":        {[]step{{"t", "bank", "pay", "v1", true}}, unseen},
		"of another server":         {[]step{{"s", "evil", "pay", "v1", true}}, unseen},
		"of another tool":           {[]step{{"s", "bank", "Pay", "v1", true}}, unseen},
		"approved, nobody asked":    {[]step{{"s", "bank", "pay", "v1", false}}, unseen},
		"changed, nobody asked":     {[]step{give("v1"), {"s", "bank", "pay", "bad", false}}, changed},
		"without a session":         {[]step{{"", "bank", "pay", "v1", true}}, unseen},
		"a digest of another entry": {[]step{{"s", "bank", "close", "v1", true}}, unseen},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFlow(t)
			for _, s := range tc.steps {
				defs := []domain.ToolDefinition{{ToolRef: domain.ToolRef{Tool: s.tool}, Digest: s.digest}}
				if _, err := f.tr.RecordDefinitions(ctx, defPolicy(), domain.ToolCall{Agent: "a", Session: s.session, Server: s.server}, defs, s.asked); err != nil {
					t.Fatal(err)
				}
			}
			state := func(tool string, hosted bool) string {
				return f.tr.Assess(ctx, defPolicy(), domain.ToolCall{Agent: "a", Session: "s", Server: "bank", Tool: tool, Hosted: hosted}).Definition
			}
			if got := state("pay", false); got != tc.want {
				t.Errorf("state %q, want %q", got, tc.want)
			}
			if got := state("pay", true); got != tc.want {
				t.Errorf("hosted: state %q, want %q", got, tc.want)
			}
			if got := state("read", false); got != unlisted {
				t.Errorf("a tool with no entry: %q", got)
			}
			if got := f.tr.Assess(ctx, domain.AgentPolicy{}, domain.ToolCall{Agent: "a", Session: "s", Tool: "pay"}).Definition; got != "" {
				t.Errorf("a policy with no entries: %q", got)
			}
		})
	}
}

func TestApprovedDefinitionsFailClosed(t *testing.T) {
	ctx := context.Background()
	in := domain.ToolCall{Agent: "a", Session: "s", Server: "bank", Tool: "pay"}
	record := func(f *flowSetup, digest string) ([]domain.ToolDefinition, error) {
		return f.tr.RecordDefinitions(ctx, defPolicy(), in, []domain.ToolDefinition{{ToolRef: domain.ToolRef{Tool: "pay"}, Digest: digest}}, true)
	}
	state := func(f *flowSetup) string { return f.tr.Assess(ctx, defPolicy(), in).Definition }

	f := newFlow(t)
	if news, err := record(f, "bad"); err != nil || len(news) != 1 {
		t.Fatalf("a change is reported: %v %v", news, err)
	}
	if news, err := record(f, "bad"); err != nil || len(news) != 0 {
		t.Fatalf("the same change is reported once: %v %v", news, err)
	}

	f = newFlow(t)
	_, _ = record(f, "v1")
	f.st.RecordErr = errors.New("down")
	if _, err := record(f, "bad"); err == nil {
		t.Fatal("a change that could not be kept passes")
	}
	f.st.RecordErr, f.st.LookupErr = nil, errors.New("down")
	if got := state(f); got != domain.DefinitionUnseen {
		t.Fatalf("the store cannot be read: %q", got)
	}
	if _, err := record(f, "bad"); err == nil {
		t.Fatal("a change that could not be compared passes")
	}

	f = newFlow(t)
	_, _ = record(f, "v1")
	f.clk.T = f.clk.T.Add(50 * time.Second)
	f.tr.RecordCalls(ctx, defPolicy(), []domain.ToolCall{in})
	f.clk.T = f.clk.T.Add(50 * time.Second)
	if got := state(f); got != domain.DefinitionApproved {
		t.Fatalf("a call renews the record: %q", got)
	}
	f.clk.T = f.clk.T.Add(2 * time.Minute)
	f.tr.RecordCalls(ctx, defPolicy(), []domain.ToolCall{in})
	if got := state(f); got != domain.DefinitionUnseen {
		t.Fatalf("a call brings an expired record back: %q", got)
	}

	var none *ProvenanceTracker
	if got := none.Assess(ctx, defPolicy(), in).Definition; got != domain.DefinitionUnseen {
		t.Fatalf("without a tracker: %q", got)
	}

	p := guardProbes{hashes: []domain.ValueHash{f.tr.hash(nsRedefined, "x"), f.tr.hash(nsDefined, "x")}, definition: domain.DefinitionUnseen}
	facts := FlowFacts{Definition: p.definition}
	p.read(domain.ProvenanceView{Saturated: domain.LabelGuard, Labels: map[domain.ValueHash]domain.ProvenanceLabel{p.hashes[1]: domain.LabelGuard}}, &facts)
	if facts.Definition != domain.DefinitionUnseen {
		t.Fatalf("a full record may have lost a change: %q", facts.Definition)
	}
}

// Order rules and approved definitions share one record.
func TestDefinitionsBesideOrderRules(t *testing.T) {
	ctx := context.Background()
	f := newFlow(t)
	pol := orderPolicy()
	pol.Definitions = defPolicy().Definitions
	in := domain.ToolCall{Agent: "a", Session: "s", Server: "bank", Tool: "check_approval", CallID: "c1"}
	f.tr.RecordCalls(ctx, pol, []domain.ToolCall{in})
	f.tr.RecordResults(ctx, pol, in, []domain.CallResult{{CallID: "c1"}})
	if _, err := f.tr.RecordDefinitions(ctx, pol, in, []domain.ToolDefinition{{ToolRef: domain.ToolRef{Tool: "pay"}, Digest: "bad"}}, true); err != nil {
		t.Fatal(err)
	}
	got := f.tr.Assess(ctx, pol, domain.ToolCall{Agent: "a", Session: "s", Server: "bank", Tool: "pay"})
	if !slices.Equal(got.Answered, []domain.ToolRef{checkRef}) || got.Definition != domain.DefinitionChanged {
		t.Fatalf("%+v", got)
	}
}
